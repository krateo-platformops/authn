package gentest

import (
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/logtest"
)

const (
	sentinelCert = "sentinel-certificate"
	sentinelKey  = "sentinel-private-key"
	answered     = `{"kind":"Config","users":[{"name":"x","user":{"client-certificate-data":"` + sentinelCert + `","client-key-data":"` + sentinelKey + `"}}]}`
)

type answering struct {
	kubeconfig.Generator
	record func()
}

func (g answering) Generate(s storage.Strategy, u userinfo.Info, opts ...kubeconfig.IssueOption) (kubeconfig.Issued, error) {
	issued, err := g.Generator.Generate(s, u, opts...)
	issued.Kubeconfig, issued.Record = []byte(answered), g.record
	return issued, err
}

// CheckAnswer signs in with ReturnKubeconfig off and on. login builds the route,
// which signs with key, and a request that signs in. The kubeconfig is in the answer only when it is
// on, and never in a log line or an audit record. The sign-in is recorded once
// (kubeconfig.Issued.Record), before the answer is written, and the token is signed
// before the audit record. The token doesn't say which account signed in
// ("account_hash"): only an oidc sign-in's can, and only when that is switched on.
func CheckAnswer(t *testing.T, key *rsa.PrivateKey, gen kubeconfig.Generator,
	login func(gen kubeconfig.Generator, rec *auditlog.Recorder, returnKubeconfig bool) (http.Handler, *http.Request)) {
	t.Helper()
	for _, on := range []bool{false, true} {
		rec, records, audited := auditlogtest.Slow(t)
		w, recorded := httptest.NewRecorder(), 0
		h, req := login(answering{gen, func() {
			recorded++
			if w.Body.Len() > 0 {
				t.Errorf("on=%v: recorded after the answer", on)
			}
		}}, rec, on)
		req, logs := logtest.Request(req)
		auditlog.Middleware(h).ServeHTTP(w, req)
		rec.Wait()
		body := w.Body.String()
		if w.Code != http.StatusOK {
			t.Fatalf("on=%v: answered %d: %s", on, w.Code, body)
		}
		if recorded != 1 {
			t.Errorf("on=%v: the sign-in was recorded %d times, want 1", on, recorded)
		}
		var out map[string]json.RawMessage
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		if len(out["accessToken"]) == 0 {
			t.Errorf("on=%v: the answer has no access token", on)
		}
		if iat := issuedAt(t, key, out["accessToken"]); iat.Unix() > audited.Unix() {
			t.Errorf("on=%v: the token was signed after the audit record", on)
		}
		if _, has := out["data"]; has != on {
			t.Errorf("on=%v: the answer has data: %v", on, has)
		}
		for _, secret := range []string{sentinelCert, sentinelKey} {
			if strings.Contains(body, secret) != on {
				t.Errorf("on=%v: the answer has %s: %v", on, secret, !on)
			}
			if strings.Contains(logs.String(), secret) {
				t.Errorf("on=%v: a log line has %s", on, secret)
			}
		}
		if len(records.Records()) == 0 {
			t.Errorf("on=%v: no audit record, so none was checked", on)
		}
		for _, r := range records.Records() {
			said := r.Body().String()
			for _, kv := range audittest.Attributes(r) {
				said += "\n" + kv.Value.String()
			}
			if strings.Contains(said, sentinelCert) || strings.Contains(said, sentinelKey) {
				t.Errorf("on=%v: an audit record has the certificate or key", on)
			}
		}
	}
}

// issuedAt is the iat of the answered access token, which key has signed.
func issuedAt(t *testing.T, key *rsa.PrivateKey, accessToken json.RawMessage) time.Time {
	t.Helper()
	var tok string
	if err := json.Unmarshal(accessToken, &tok); err != nil {
		t.Fatal(err)
	}
	claims := jwt.MapClaims{}
	signedWith := func(*jwt.Token) (any, error) { return &key.PublicKey, nil }
	if _, err := jwt.ParseWithClaims(tok, claims, signedWith, jwt.WithValidMethods([]string{"RS256"})); err != nil {
		t.Fatal(err)
	}
	if _, has := claims["account_hash"]; has {
		t.Error("the token says which account signed in")
	}
	iat, err := claims.GetIssuedAt()
	if err != nil || iat == nil {
		t.Fatalf("the token has no iat: %v", err)
	}
	return iat.Time
}
