package ldap

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"text/template"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/helpers/kube/resolvers"
	"github.com/krateo-platformops/authn/internal/helpers/kube/secrets"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/shortid"
	"github.com/krateo-platformops/authn/internal/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
)

const (
	filterTemplate = "(|(cn=$USERNAME)(uid=$USERNAME)(userPrincipalName=$USERNAME)(mail=$USERNAME))"

	// The group search defaults (spec.groupSearch).
	defaultGroupFilter        = "(|(member={{.DN}})(uniqueMember={{.DN}}))"
	defaultGroupNameAttribute = "cn"
)

type ldapConfig struct {
	// name is the LDAPConfig's name, the issuer of the subjects it
	// authenticates (userinfo.Subject).
	name       string
	dialURL    string
	bindDN     string
	bindSecret string
	baseDN     string
	tls        bool
	// tlsConfig verifies the server for StartTLS and ldaps:// (authn#160).
	tlsConfig *tls.Config

	groupBaseDN   string
	groupFilter   *template.Template
	groupNameAttr string
	// groupPrefix is spec.groupPrefix: put in front of every group name the
	// search returns, before any check ("" puts nothing).
	groupPrefix string
}

// groupFilterVars are the values spec.groupSearch.filter is rendered with.
// Each is escaped for an LDAP filter (ldap.EscapeFilter) before it is
// substituted, so neither the username nor the DN can inject filter syntax.
type groupFilterVars struct {
	DN       string // the DN the user bound as
	Username string // the login name
}

// parseGroupFilter parses a spec.groupSearch.filter template and checks it
// renders a valid LDAP filter, so a bad one fails before any bind.
func parseGroupFilter(text string) (*template.Template, error) {
	tmpl, err := template.New("groupSearch.filter").Parse(text)
	if err != nil {
		return nil, err
	}
	sample, err := renderGroupFilter(tmpl, "uid=sample,dc=example", "sample")
	if err != nil {
		return nil, err
	}
	if _, err := ldap.CompileFilter(sample); err != nil {
		return nil, fmt.Errorf("it renders %q, not an LDAP filter: %w", sample, err)
	}
	return tmpl, nil
}

// renderGroupFilter renders the group filter for the user who bound as dn
// with the login name username, escaping both.
func renderGroupFilter(tmpl *template.Template, dn, username string) (string, error) {
	var buf bytes.Buffer
	err := tmpl.Execute(&buf, groupFilterVars{
		DN:       ldap.EscapeFilter(dn),
		Username: ldap.EscapeFilter(username),
	})
	return buf.String(), err
}

// configUnusable is the failure of the LDAPConfig name for reason, which only
// the server log names.
func configUnusable(name string, reason error) error {
	return status.FailedPrivately(CauseLDAPConfigInvalid, errors.New("the LDAPConfig can't be used"),
		fmt.Errorf("LDAPConfig %q: %w", name, reason))
}

// getConfig reads the LDAPConfig name and its bind Secret. An LDAPConfig that
// doesn't exist is the caller's mistake (404); one authn can't read, or whose
// bind Secret it can't read, is authn's failure (500), and so is one whose
// spec.groupSearch.filter is unusable (LDAPConfigInvalid), found here, before
// any connection to the server.
func getConfig(rc *rest.Config, name string) (ldapConfig, error) {
	if len(rest.IsValidPathSegmentName(name)) > 0 {
		// No LDAPConfig can have this name; looking it up would fail client-side.
		return ldapConfig{}, status.CauseError{Code: http.StatusNotFound, Cause: CauseLDAPConfigNotFound,
			Err: fmt.Errorf("LDAPConfig %q not found", name)}
	}
	cfg, err := resolvers.LDAPConfigGet(rc, name)
	switch {
	case apierrors.IsNotFound(err):
		return ldapConfig{}, status.CauseError{Code: http.StatusNotFound, Cause: CauseLDAPConfigNotFound,
			Err: fmt.Errorf("LDAPConfig %q not found", name)}
	case err != nil:
		return ldapConfig{}, status.Failed(CauseLDAPConfigLookupFailed, fmt.Errorf("unable to resolve LDAP configuration: %w", err))
	}

	res := ldapConfig{
		name:    name,
		dialURL: cfg.Spec.DialURL,
		baseDN:  cfg.Spec.BaseDN,
		bindDN:  ptr.Deref(cfg.Spec.BindDN, ""),
		tls:     ptr.Deref(cfg.Spec.TLS, false),

		groupBaseDN:   cfg.Spec.BaseDN,
		groupNameAttr: defaultGroupNameAttribute,
	}

	// The CRD's pattern already refuses a bad prefix; an apiserver that predates
	// it, or a config written before the CRD was upgraded, is refused here.
	if p := cfg.Spec.GroupPrefix; p != "" {
		if !groupPrefixPattern.MatchString(p) || len(p) > maxGroupPrefixLength {
			return res, status.Failed(CauseLDAPConfigInvalid,
				fmt.Errorf("LDAPConfig %q: spec.groupPrefix must start and end with \"/\", with path segments of letters, digits, \".\", \"_\", \":\" and \"-\", and be at most %d characters", name, maxGroupPrefixLength))
		}
		res.groupPrefix = p
	}

	groupFilter := defaultGroupFilter
	if gs := cfg.Spec.GroupSearch; gs != nil {
		if gs.BaseDN != "" {
			res.groupBaseDN = gs.BaseDN
		}
		if gs.Filter != "" {
			groupFilter = gs.Filter
		}
		if gs.NameAttribute != "" {
			res.groupNameAttr = gs.NameAttribute
		}
	}
	tmpl, err := parseGroupFilter(groupFilter)
	if err != nil {
		return res, status.Failed(CauseLDAPConfigInvalid,
			fmt.Errorf("LDAPConfig %q: invalid spec.groupSearch.filter: %w", name, err))
	}
	res.groupFilter = tmpl

	if ref := cfg.Spec.BindSecret; ref != nil {
		sec, err := secrets.GetReferenced(context.Background(), rc, "spec.bindSecret", ref)
		if errors.Is(err, secrets.ErrNotOwnNamespace) {
			return res, configUnusable(name, err)
		}
		if err != nil {
			return res, status.Failed(CauseLDAPConfigLookupFailed, fmt.Errorf("reading the bind secret: %w", err))
		}
		if val, ok := sec.Data[ref.Key]; ok {
			res.bindSecret = string(val)
		}
	}

	// The server is verified against spec.tlsCA, or the system roots. A CA
	// authn can't read is authn's failure; one that holds no certificate is
	// a misconfigured LDAPConfig. Both are found here, before any connection.
	var roots *x509.CertPool
	if ref := cfg.Spec.TLSCA; ref != nil {
		sec, err := secrets.GetReferenced(context.Background(), rc, "spec.tlsCA", ref)
		if errors.Is(err, secrets.ErrNotOwnNamespace) {
			return res, configUnusable(name, err)
		}
		if err != nil {
			return res, status.Failed(CauseLDAPConfigLookupFailed, fmt.Errorf("reading spec.tlsCA: %w", err))
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(sec.Data[ref.Key]) {
			return res, status.Failed(CauseLDAPConfigInvalid,
				fmt.Errorf("LDAPConfig %q: spec.tlsCA key %q holds no PEM certificate", name, ref.Key))
		}
	}
	tlsConfig, err := verifyingTLSConfig(res.dialURL, roots)
	if err != nil {
		return res, status.Failed(CauseLDAPConfigInvalid, fmt.Errorf("LDAPConfig %q: %w", name, err))
	}
	res.tlsConfig = tlsConfig

	return res, nil
}

// How long a sign-in waits for the LDAP server: connectLimit to connect, and
// exchangeLimit for everything, the connection included. The portal gives up
// after 30 seconds, and the issuance that follows ends its own wait 40 seconds
// after the request arrived (answerby), so both get their answer.
const (
	connectLimit  = 10 * time.Second
	exchangeLimit = 20 * time.Second
)

// dial connects to the LDAP server, verifying an ldaps:// server with
// tlsConfig; tests replace it with a fake.
var dial = func(url string, tlsConfig *tls.Config) (ldap.Client, error) {
	return connect(url, tlsConfig, connectLimit, exchangeLimit)
}

// connect is dial with its limits. The one deadline is set on the connection
// itself, so it holds for every request and for the StartTLS handshake, which
// go-ldap's own request timeout doesn't cover: once it passes, whatever waits
// for the server ends with an error.
func connect(dialURL string, tlsConfig *tls.Config, connectLimit, exchangeLimit time.Duration) (ldap.Client, error) {
	until := time.Now().Add(exchangeLimit)
	dialer := &net.Dialer{Timeout: connectLimit, Deadline: until}
	u, err := url.Parse(dialURL)
	if err != nil {
		return nil, ldap.NewError(ldap.ErrorNetwork, err)
	}
	address := func(defaultPort string) string {
		port := u.Port()
		if port == "" {
			port = defaultPort
		}
		return net.JoinHostPort(u.Hostname(), port)
	}

	var conn net.Conn
	switch u.Scheme {
	case "ldap":
		conn, err = dialer.Dial("tcp", address(ldap.DefaultLdapPort))
	case "ldaps":
		// The dialer's limits cover the TLS handshake as well.
		var tlsConn *tls.Conn
		if tlsConn, err = tls.DialWithDialer(dialer, "tcp", address(ldap.DefaultLdapsPort), tlsConfig); err == nil {
			conn = tlsConn
		}
	default:
		return ldap.DialURL(dialURL, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(tlsConfig))
	}
	if err != nil {
		return nil, ldap.NewError(ldap.ErrorNetwork, err)
	}
	if err := conn.SetDeadline(until); err != nil {
		_ = conn.Close()
		return nil, ldap.NewError(ldap.ErrorNetwork, err)
	}
	c := ldap.NewConn(conn, u.Scheme == "ldaps")
	c.Start()
	return c, nil
}

// verifyingTLSConfig is the TLS the LDAP login uses for StartTLS and
// ldaps:// (authn#160): the server's certificate verified for the host in
// dialURL, against roots, or the system roots when roots is nil. Never
// InsecureSkipVerify: a bind sends the user's password, and an unverified
// server could be anyone in the path.
func verifyingTLSConfig(dialURL string, roots *x509.CertPool) (*tls.Config, error) {
	u, err := url.Parse(dialURL)
	if err != nil {
		return nil, fmt.Errorf("spec.dialURL %q isn't a URL: %w", dialURL, err)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("spec.dialURL %q names no host to verify the server's certificate for", dialURL)
	}
	return &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12}, nil
}

// doLogin authenticates username against the LDAP server. Every error it
// returns is a status.CauseError: the caller's refusal (the user is unknown,
// ambiguous, or its bind is refused) or authn's failure (the server can't be
// reached, or refuses authn's own bind or search). An unknown user and a
// refused bind are the same InvalidCredentials body, so a caller can't probe
// which users exist; the real reason only reaches the log.
func doLogin(username, password string, cfg ldapConfig) (userinfo.Info, error) {
	l, err := dial(cfg.dialURL, cfg.tlsConfig)
	if err != nil {
		return nil, status.Failed(CauseLDAPUnavailable, ldapResult(err))
	}
	defer l.Close()

	if cfg.tls {
		// Reconnect with TLS
		err = l.StartTLS(cfg.tlsConfig)
		if err != nil {
			return nil, status.Failed(CauseLDAPUnavailable, ldapResult(err))
		}
	}

	// First bind as authn itself
	err = bindForSearch(l, cfg)
	if err != nil {
		return nil, serverFailure(CauseLDAPBindFailed, err)
	}

	// Search for the given username. Ask only for the attributes
	// ldapEntryToUserInfo reads: never userPassword, whose hash authn has no
	// use for.
	searchRequest := ldap.NewSearchRequest(
		cfg.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		strings.ReplaceAll(filterTemplate, "$USERNAME", ldap.EscapeFilter(username)),
		//fmt.Sprintf("(&(objectClass=person)(uid=%s))", ldap.EscapeFilter(username)),
		[]string{"uid", "cn", "mail"},
		nil,
	)

	sr, err := l.Search(searchRequest)
	if err != nil {
		return nil, serverFailure(CauseLDAPSearchFailed, err)
	}

	if len(sr.Entries) == 0 {
		// Equal work for known and unknown users: a known user costs a second
		// bind, so an unknown one makes it too, as an entry that cannot exist,
		// with the typed password, and ignores the result.
		// A lost connection is the server's failure, as it is for a known user.
		if err := l.Bind(absentDN(cfg.baseDN), password); lostConnection(err) {
			return nil, serverFailure(CauseLDAPBindFailed, err)
		}
		return nil, auditlog.Refusing(invalidCredentials(errNotFound), auditlog.SignInUnknownAccount, auditlog.Target{})
	}

	if len(sr.Entries) > 1 {
		return nil, auditlog.Refusing(status.CauseError{Code: http.StatusMultipleChoices, Cause: CauseAmbiguousUser, Err: errTooManyEntries},
			auditlog.SignInAmbiguousAccount, auditlog.Target{})
	}

	user := sr.Entries[0]
	// Bind as the user to verify their password
	err = l.Bind(user.DN, password)
	if err != nil {
		if refusesUser(err) {
			// The target is the username this entry's sign-in gives: never the
			// name as typed, never the DN.
			return nil, auditlog.Refusing(invalidCredentials(ldapResult(err)), auditlog.SignInBadPassword,
				auditlog.Target{Name: ldapEntryToUserInfo(user, nil, cfg.name).GetUserName()})
		}
		return nil, serverFailure(CauseLDAPBindFailed, err)
	}

	// Now search for the groups the user belongs to (spec.groupSearch).
	groupFilter, err := renderGroupFilter(cfg.groupFilter, user.DN, username)
	if err != nil {
		return nil, status.Failed(CauseLDAPConfigInvalid, fmt.Errorf("rendering spec.groupSearch.filter: %w", err))
	}
	groupSearchRequest := ldap.NewSearchRequest(
		cfg.groupBaseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		groupFilter,
		[]string{cfg.groupNameAttr},
		nil,
	)

	groupSR, err := l.Search(groupSearchRequest)
	if err != nil {
		return nil, serverFailure(CauseLDAPSearchFailed, err)
	}

	// The user's groups are exactly what the group search found (#72): the
	// user entry's own attributes (e.g. ou) are not groups.
	return ldapEntryToUserInfo(user, prefixed(cfg.groupPrefix, groupNames(groupSR.Entries, cfg.groupNameAttr)), cfg.name), nil
}

// bindForSearch binds as spec.bindDN, or anonymously when the LDAPConfig names
// neither a bindDN nor a password. go-ldap refuses an empty password in Bind,
// so the anonymous bind has its own call. A bindDN without a password stays
// refused: a server may take that for an anonymous bind (RFC 4513, 5.1.2), and
// the person's own bind goes through Bind for the same reason.
func bindForSearch(l ldap.Client, cfg ldapConfig) error {
	if cfg.bindDN == "" && cfg.bindSecret == "" {
		return l.UnauthenticatedBind("")
	}
	return l.Bind(cfg.bindDN, cfg.bindSecret)
}

// absentDN is a DN under baseDN that no entry has: its one RDN is random, and
// never derived from anything the caller sent.
func absentDN(baseDN string) string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	rdn := "cn=authn-absent-" + hex.EncodeToString(b[:])
	if baseDN == "" {
		return rdn
	}
	return rdn + "," + baseDN
}

// groupPrefixPattern is spec.groupPrefix's CRD pattern.
var groupPrefixPattern = regexp.MustCompile(`^/([A-Za-z0-9._:-]+/)+$`)

// maxGroupPrefixLength is spec.groupPrefix's CRD maxLength.
const maxGroupPrefixLength = 63

// prefixed puts prefix in front of every group name (spec.groupPrefix). It is
// applied here, before the identity exists, so that the name every later check,
// the certificate's O, the token and the audit record carry is the prefixed one.
func prefixed(prefix string, groups []string) []string {
	if prefix == "" {
		return groups
	}
	out := make([]string, len(groups))
	for i, g := range groups {
		out[i] = prefix + g
	}
	return out
}

// groupNames names each group entry by its nameAttr value, in order and
// without duplicates. Attribute names are case-insensitive. An entry without
// the attribute is skipped, not named "".
func groupNames(entries []*ldap.Entry, nameAttr string) []string {
	groups := []string{}
	seen := map[string]bool{}
	for _, entry := range entries {
		name := entry.GetEqualFoldAttributeValue(nameAttr)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		groups = append(groups, name)
	}
	return groups
}

// invalidCredentials refuses the caller with the one InvalidCredentials body;
// reason goes to the log only.
func invalidCredentials(reason error) error {
	return status.RefusedPrivately(CauseInvalidCredentials, errInvalidCredentials, reason)
}

// refusesUser reports whether err is the server's (or the client's) verdict on
// the user's own credentials: wrong password, an authentication the server won't
// accept for this user (e.g. a disabled account), or an empty password.
func refusesUser(err error) bool {
	for _, code := range []uint16{
		ldap.LDAPResultInvalidCredentials,
		ldap.LDAPResultInappropriateAuthentication,
		ldap.LDAPResultUnwillingToPerform,
		ldap.ErrorEmptyPassword,
	} {
		if ldap.IsErrorWithCode(err, code) {
			return true
		}
	}
	return false
}

// serverFailure is authn's failure talking to the LDAP server: a lost
// connection is LDAPUnavailable, any other error is cause.
func serverFailure(cause status.CauseType, err error) error {
	if lostConnection(err) {
		return status.Failed(CauseLDAPUnavailable, ldapResult(err))
	}
	return status.Failed(cause, ldapResult(err))
}

// lostConnection reports whether err is the connection's, not an answer of the
// server. go-ldap gives a read or write that failed under a waiting request
// back without a result code of any kind.
func lostConnection(err error) bool {
	if err == nil {
		return false
	}
	var le *ldap.Error
	return !errors.As(err, &le) || le.ResultCode == ldap.ErrorNetwork
}

// ldapResult describes err by its LDAP result code alone, and a lost
// connection by its kind: a server's diagnostic message can carry the DN or
// the login name, and the error is logged as well as answered. err stays
// reachable to errors.As (ldap.IsErrorWithCode).
func ldapResult(err error) error {
	var le *ldap.Error
	if !errors.As(err, &le) {
		return kerr.Described("the LDAP request failed", err)
	}
	text := fmt.Sprintf("LDAP result %d (%s)", le.ResultCode, ldap.LDAPResultCodeMap[le.ResultCode])
	if le.ResultCode == ldap.ErrorNetwork && le.Err != nil {
		text += ": " + kerr.Transport(le.Err)
	}
	return kerr.Described(text, err)
}

// ldapEntryToUserInfo is the identity of the user entry, with groups (from the
// group search). NewDefaultUser drops reserved groups (krateo:loa:). Its
// subject is the entry's DN, issued by the LDAPConfig named config. It has no
// avatar address: a directory entry carries none, and authn never makes one up
// from the person's data (a browser would send that data to whoever serves it).
func ldapEntryToUserInfo(entry *ldap.Entry, groups []string, config string) userinfo.Info {
	exts := userinfo.Extensions{}
	exts.Add("name", entry.GetAttributeValue("cn"))
	exts.Add("email", entry.GetAttributeValue("mail"))

	uid, _ := shortid.Generate()
	nfo := userinfo.NewDefaultUser(
		entry.GetAttributeValue("uid"), uid,
		groups, exts)
	nfo.Subject = userinfo.Subject{Issuer: config, ID: entry.DN}

	return nfo
}
