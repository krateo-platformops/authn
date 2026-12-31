package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
)

const (
	// replayAudience is fixed in the replay service and in the gateway's route.
	replayAudience = "krateo-pam-replay"
	replayRoute    = "/replay/v1/sessions"
	castType       = "application/x-asciicast"

	// defaultReplayTimeout covers the replay service's own limits at their
	// defaults: 5 min to open, 5 s for its audit record, 15 min to send.
	defaultReplayTimeout = 21 * time.Minute
	// defaultReplayMax is the hop's default limit on one stored recording.
	defaultReplayMax = 512 << 20
	// maxListBody and maxListPages bound a listing.
	maxListBody  = 8 << 20
	maxListPages = 200
)

// Exit codes of `replay`. 1 is any other failure, 2 a wrong command line.
const (
	exitOK         = 0
	exitFailed     = 1
	exitUsage      = 2
	exitIncomplete = 3 // written, but the recording has no end
	exitRefused    = 4 // by authn or the gateway
	exitNotFound   = 5
	exitCheck      = 6 // the recording failed its check, or the answer does not say how it went
	exitLater      = 7
	exitCut        = 8 // the answer broke off, or passed --max-bytes or --timeout
)

type replayConfig struct {
	config
	Gateway      string
	Day, ID      string
	List         string
	Output       string
	Overwrite    bool
	Raw          bool
	ExpectPieces int
	ExpectHead   string
	Timeout      time.Duration
	MaxBytes     int64
}

// replayError is a failure with its exit code.
type replayError struct {
	code int
	msg  string
}

func (e *replayError) Error() string { return e.msg }

func failWith(code int, format string, a ...any) error {
	return &replayError{code: code, msg: fmt.Sprintf(format, a...)}
}

var (
	sessionIDRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	sha256RE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func validDay(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return err == nil
}

func parseReplayFlags(args []string, stderr io.Writer) (*replayConfig, error) {
	c := &replayConfig{}
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, "usage: kubectl krateo-pam replay <day>/<session id> [flags]\n       kubectl krateo-pam replay --list <day> [flags]\n\nThe day is the UTC day the session started, as YYYY-MM-DD.\n\n")
		fs.PrintDefaults()
	}
	fs.StringVar(&c.Gateway, "gateway", envOr("KRATEO_PAM_GATEWAY", ""), "the gateway's base URL, https and without a path (env KRATEO_PAM_GATEWAY)")
	fs.StringVar(&c.List, "list", "", "list the recordings of this UTC day (YYYY-MM-DD) instead of opening one")
	fs.StringVar(&c.Output, "output", "", "write the recording to this new file, mode 0600, instead of standard output")
	fs.BoolVar(&c.Overwrite, "overwrite", false, "let --output replace a file that exists")
	fs.BoolVar(&c.Raw, "raw", false, "write the recording byte for byte, with the control sequences that can act on the terminal of whoever plays it")
	fs.IntVar(&c.ExpectPieces, "expect-pieces", 0, "the number of pieces in the session's closing audit record (with --expect-head-sha256)")
	fs.StringVar(&c.ExpectHead, "expect-head-sha256", "", "the SHA-256 of the last piece in the session's closing audit record (with --expect-pieces)")
	fs.DurationVar(&c.Timeout, "timeout", defaultReplayTimeout, "the longest one request to the gateway may take, answer included")
	fs.Int64Var(&c.MaxBytes, "max-bytes", defaultReplayMax, "the largest recording accepted; it is held in memory")
	c.signInFlags(fs)
	var names []string
	for { // the recording may stand before, between or after the flags
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if args = fs.Args(); len(args) == 0 {
			break
		}
		names, args = append(names, args[0]), args[1:]
	}
	return c, c.validate(names)
}

func (c *replayConfig) validate(names []string) error {
	if c.List != "" {
		if len(names) != 0 || c.Output != "" || c.Overwrite || c.Raw || c.ExpectPieces != 0 || c.ExpectHead != "" {
			return errors.New("--list takes no recording and none of --output, --overwrite, --raw and --expect-*")
		}
		if !validDay(c.List) {
			return fmt.Errorf("--list %q is not a day (YYYY-MM-DD)", c.List)
		}
	} else {
		if len(names) != 1 {
			return errors.New("name one recording, as <day>/<session id>; --list <day> shows the names of a day")
		}
		day, id, _ := strings.Cut(names[0], "/")
		if !validDay(day) || !sessionIDRE.MatchString(id) {
			return fmt.Errorf("%q is not a recording: it is <day>/<session id>, with the UTC day the session started; --list <day> shows the names of a day", names[0])
		}
		c.Day, c.ID = day, id
	}
	if (c.ExpectPieces != 0) != (c.ExpectHead != "") {
		return errors.New("--expect-pieces and --expect-head-sha256 go together: with only one the recording is not compared")
	}
	if c.ExpectPieces < 0 || (c.ExpectHead != "" && !sha256RE.MatchString(c.ExpectHead)) {
		return errors.New("--expect-pieces must be a positive number and --expect-head-sha256 64 lower-case hex characters")
	}
	if c.Overwrite && c.Output == "" {
		return errors.New("--overwrite needs --output")
	}
	if c.Timeout <= 0 || c.MaxBytes <= 0 {
		return errors.New("--timeout and --max-bytes must be positive")
	}
	if err := checkURL("--gateway", c.Gateway); err != nil {
		return err
	}
	c.Gateway = strings.TrimRight(c.Gateway, "/")
	if u, err := url.Parse(c.Gateway); err != nil || u.Path != "" {
		return errors.New("--gateway must have no path: the replay route is always " + replayRoute)
	}
	return c.validateSignIn()
}

// replayer runs one `replay`.
type replayer struct {
	cfg    *replayConfig
	stdout io.Writer
	stderr io.Writer
	// tty says that stdout is a terminal.
	tty bool
	// secrets are the tokens held; no message may show one, whatever a server
	// puts in its answer.
	secrets []string
}

func runReplay(args []string) int {
	return replay(args, os.Stdout, os.Stderr, isCharDevice(os.Stdout))
}

// isCharDevice reports a terminal (and /dev/null, where it does not matter).
func isCharDevice(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func replay(args []string, stdout, stderr io.Writer, tty bool) int {
	cfg, err := parseReplayFlags(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	if err == nil && cfg.Raw && cfg.Output == "" && tty {
		err = errors.New("--raw does not write to a terminal: use --output <file> or a pipe")
	}
	if err == nil && cfg.Output != "" {
		err = checkOutput(cfg.Output, cfg.Overwrite) // before the sign-in, not after it
	}
	if err != nil {
		fmt.Fprintf(stderr, "krateo-pam: %v\n", err)
		return exitUsage
	}
	r := &replayer{cfg: cfg, stdout: stdout, stderr: stderr, tty: tty}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if cfg.List != "" {
		err = r.list(ctx)
	} else {
		err = r.open(ctx)
	}
	if err == nil {
		return exitOK
	}
	if ctx.Err() != nil {
		err = errors.New("interrupted")
	}
	r.logf("%v", err)
	return exitCodeOf(err)
}

func exitCodeOf(err error) int {
	var re *replayError
	var ae *AuthnError
	switch {
	case errors.As(err, &re):
		return re.code
	case errors.As(err, &ae):
		switch ae.HTTP {
		case http.StatusUnauthorized, http.StatusForbidden:
			return exitRefused
		case http.StatusServiceUnavailable, http.StatusTooManyRequests:
			return exitLater
		}
	}
	return exitFailed
}

// logf writes one message to stderr: printable, and without a token even if a
// server's answer repeated one.
func (r *replayer) logf(format string, a ...any) {
	fmt.Fprintf(r.stderr, "krateo-pam: %s\n", printable(r.redact(fmt.Sprintf(format, a...))))
}

func (r *replayer) redact(s string) string {
	for _, t := range r.secrets {
		s = strings.ReplaceAll(s, t, "[token]")
	}
	return s
}

// header is a header value fit for a message. The token goes first: a cut one
// would no longer be recognised.
func (r *replayer) header(v string) string { return sanitize(r.redact(v)) }

// token signs the person in and returns the token for the replay route.
func (r *replayer) token(ctx context.Context) (string, error) {
	s := &session{
		cfg: &r.cfg.config, client: newClient(r.cfg.Authn, r.cfg.CAPool), timeout: callbackTimeout, now: time.Now,
		stderr: func(f string, a ...any) { fmt.Fprintf(r.stderr, f, a...) },
	}
	su, err := s.stepUp(ctx)
	if err != nil {
		return "", err
	}
	r.secrets = append(r.secrets, su.Token)
	tok, err := s.client.ExchangeAudience(ctx, su.Token, replayAudience)
	if err != nil {
		return "", err
	}
	r.secrets = append(r.secrets, tok)
	return tok, nil
}

// get asks the gateway. It returns only an answer of 200 with the media type
// asked for; the caller closes it.
func (r *replayer) get(ctx context.Context, hc *http.Client, token, pathAndQuery, mediaType string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.cfg.Gateway+pathAndQuery, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept-Encoding", "identity") // --max-bytes counts what is received
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the gateway did not answer: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, gatewayFailure(resp, strings.TrimSpace(string(b)))
	}
	if got, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";"); !strings.EqualFold(strings.TrimSpace(got), mediaType) {
		resp.Body.Close()
		return nil, failWith(exitFailed, "the answer is not from the replay service (its type is %q): is --gateway right, and is sessionReplay on there?", r.header(got))
	}
	return resp, nil
}

// gatewayFailure explains an answer other than 200. The service's fixed
// sentences are recognised, and no other text of an answer is shown.
func gatewayFailure(resp *http.Response, text string) error {
	st := resp.StatusCode
	switch {
	case st == http.StatusUnauthorized:
		return failWith(exitRefused, "the gateway did not accept the sign-in (HTTP 401): sign in again; if it stays so, the gateway and authn disagree on the issuer, the audience %s or the time", replayAudience)
	case st == http.StatusForbidden:
		return failWith(exitRefused, "the gateway refused (HTTP 403): you are not in the auditors' group, or it is a recording of your own session, which another auditor must open")
	case st == http.StatusNotFound:
		return failWith(exitNotFound, "not found (HTTP 404): check the session id and the day, which is the UTC day the session STARTED")
	case st == http.StatusConflict:
		switch text {
		case "the recording is not intact and is not shown":
			return failWith(exitCheck, "THE RECORDING IS NOT INTACT: its check failed, and the gateway does not show it; nothing was written")
		case "the recording does not match the values given and is not shown":
			return failWith(exitCheck, "THE RECORDING DOES NOT MATCH the --expect-* values of the closing audit record, and the gateway does not show it; nothing was written")
		case "the recording is larger than this service is set to open and is not shown":
			return failWith(exitFailed, "the recording is larger than the replay service is set to open; this says nothing about whether it is intact. An administrator can raise sessionReplay.limits")
		}
		return failWith(exitCheck, "the gateway does not show this recording (HTTP 409), for a reason this version does not know; nothing was written")
	case st == http.StatusServiceUnavailable && text == "the audit record could not be written; nothing was shown":
		return failWith(exitLater, "try again later: the opening could not be written to the audit records, so nothing was shown (HTTP 503)")
	case st == http.StatusTooManyRequests || st == http.StatusBadGateway || st == http.StatusServiceUnavailable || st == http.StatusGatewayTimeout:
		wait, why := "", "unavailable"
		if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n > 0 {
			wait = fmt.Sprintf(", in %d seconds or more", n)
		}
		if text == "busy, try again later" {
			why = "busy"
		}
		return failWith(exitLater, "try again later%s: the replay service is %s (HTTP %d); nothing was written", wait, why, st)
	case st >= 300 && st < 400:
		return failWith(exitFailed, "the gateway answered with a redirect (HTTP %d), which is not followed: the token goes to --gateway only", st)
	}
	return failWith(exitFailed, "the gateway answered HTTP %d", st)
}

func (r *replayer) client() *http.Client {
	hc := newClient(r.cfg.Gateway, r.cfg.CAPool).HTTP // TLS and redirects as everywhere in the plugin
	hc.Timeout = r.cfg.Timeout
	return hc
}

// open gets one recording whole, and only then writes it: a recording that
// breaks off is never taken for one that ended, every message comes before a
// player starts to draw, and a slow player does not run into the service's
// time limit for sending.
func (r *replayer) open(ctx context.Context) error {
	c := r.cfg
	tok, err := r.token(ctx)
	if err != nil {
		return err
	}
	path := replayRoute + "/" + c.Day + "/" + c.ID
	compared := c.ExpectHead != ""
	if compared {
		path += "?" + url.Values{"expect_session": {c.ID}, "expect_pieces": {strconv.Itoa(c.ExpectPieces)}, "expect_head_sha256": {c.ExpectHead}}.Encode()
	}
	r.logf("asking for the recording; checking it can take minutes...")
	resp, err := r.get(ctx, r.client(), tok, path, castType)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	check, status := resp.Header.Get("X-Recording-Check"), resp.Header.Get("X-Recording-Status")
	incomplete := check == "incomplete" && status != "complete"
	switch {
	case incomplete:
	case status == "incomplete" || check == "incomplete":
		return failWith(exitCheck, "the gateway contradicts itself on whether the recording is complete; nothing was written")
	case check == "ok" && compared, check == "unconfirmed" && !compared:
	case check == "":
		return failWith(exitCheck, "the gateway does not say how the recording was checked (no X-Recording-Check header); nothing was written")
	default:
		return failWith(exitCheck, "the check of the recording did not succeed (X-Recording-Check: %s); nothing was written", r.header(check))
	}
	data, err := readWhole(resp, c.MaxBytes)
	if err != nil {
		return err
	}
	render := func(w io.Writer) (int, error) {
		if c.Raw {
			_, err := io.Copy(w, data.reader())
			return 0, err
		}
		return renderCast(data.reader(), w, r.tty && c.Output == "")
	}
	removed, err := render(io.Discard) // all of it is read once before a byte is written
	if err != nil {
		return fmt.Errorf("%w; nothing was written", err)
	}

	pieces, head := resp.Header.Get("X-Recording-Pieces"), resp.Header.Get("X-Recording-Head")
	switch {
	case incomplete:
		r.logf("THE RECORDING IS INCOMPLETE: it has no end. The session is still running, or its recording was cut short")
	case compared:
		r.logf("the recording matches the closing audit record's values you gave")
	default:
		r.logf("the recording is consistent in itself, but was NOT compared with the session's closing audit record: use --expect-pieces and --expect-head-sha256")
	}
	if !compared && len(pieces) <= 10 && sha256RE.MatchString(head) {
		r.logf("pieces %s, SHA-256 of the last piece %s", pieces, head)
	}
	switch {
	case c.Raw:
		r.logf("written as recorded (--raw): playing it can act on your terminal")
	case r.tty && c.Output == "":
		r.logf("showing the text only; to see it as it looked, pipe it: ... | asciinema play -")
	case removed > 0:
		r.logf("%d control sequences or characters that could act on a terminal were taken out; --raw keeps them", removed)
	}
	r.logf("a recording can hold secrets that were on the screen: do not share it or upload it")

	if c.Output != "" {
		err = writeOutput(c.Output, c.Overwrite, func(w io.Writer) error { _, err := render(w); return err })
	} else {
		// From here Ctrl-C ends the process, also while it waits for a paused player.
		signal.Reset(syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
		_, err = render(r.stdout)
	}
	if err != nil {
		return failWith(exitFailed, "cannot write the recording: %v", err)
	}
	if incomplete {
		return failWith(exitIncomplete, "the recording is incomplete (exit code %d)", exitIncomplete)
	}
	return nil
}

// chunks holds an answer in memory without ever copying it to grow.
type chunks [][]byte

func (c chunks) reader() io.Reader {
	rs := make([]io.Reader, len(c))
	for i, b := range c {
		rs[i] = bytes.NewReader(b)
	}
	return io.MultiReader(rs...)
}

// readWhole reads an answer to its end, which must be a certain one: a
// transfer that broke off is an error.
func readWhole(resp *http.Response, limit int64) (chunks, error) {
	if resp.ProtoMajor == 1 && resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 {
		return nil, failWith(exitCut, "the answer has no length, so nobody can tell whether it is whole; nothing was written")
	}
	var out chunks
	var total int64
	for {
		b := make([]byte, 256<<10)
		n := 0
		var err error
		for n < len(b) && err == nil {
			var m int
			m, err = resp.Body.Read(b[n:])
			n += m
		}
		if total += int64(n); total > limit {
			return nil, failWith(exitCut, "the recording is larger than --max-bytes %d; nothing was written", limit)
		}
		out = append(out, b[:n])
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, failWith(exitCut, "the recording broke off after %d bytes (%v); nothing was written: open it again", total, err)
		}
	}
}

// checkOutput refuses a path that --output may not write.
func checkOutput(path string, overwrite bool) error {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if dir, derr := os.Stat(filepath.Dir(path)); derr != nil || !dir.IsDir() {
			return fmt.Errorf("--output: there is no directory %s", filepath.Dir(path))
		}
		return nil
	case err != nil:
		return fmt.Errorf("--output: %w", err)
	case !overwrite:
		return fmt.Errorf("--output %s exists: choose another name, or give --overwrite", path)
	case !fi.Mode().IsRegular():
		return fmt.Errorf("--output %s is not a regular file, and is not replaced", path)
	}
	return nil
}

// writeOutput writes a file of mode 0600. Without overwrite the file must not
// exist, a link included; with it, a new file takes the place of the old one,
// whose mode and content are not kept.
func writeOutput(path string, overwrite bool, write func(io.Writer) error) (err error) {
	var f *os.File
	if overwrite {
		if err := checkOutput(path, true); err != nil {
			return err
		}
		f, err = os.CreateTemp(filepath.Dir(path), ".krateo-pam-*") // 0600
	} else {
		f, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	}
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
	}()
	if err = write(f); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if overwrite {
		err = os.Rename(f.Name(), path)
	}
	return err
}

// recordingEntry is what the plugin shows of one entry of a listing.
type recordingEntry struct {
	ID              string `json:"id"`
	Start           string `json:"start"`
	User            string `json:"user"`
	Namespace       string `json:"namespace"`
	Pod             string `json:"pod"`
	DurationSeconds *int64 `json:"duration_seconds"`
	State           string `json:"state"`
	Own             bool   `json:"own"`
	Readable        bool   `json:"readable"`
	Anomaly         string `json:"anomaly"`
}

// list prints the recordings of one day, all pages.
func (r *replayer) list(ctx context.Context) error {
	tok, err := r.token(ctx)
	if err != nil {
		return err
	}
	hc := r.client()
	var all []recordingEntry
	cursor := ""
	for page := 1; ; page++ {
		q := url.Values{"day": {r.cfg.List}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var next string
		var entries []recordingEntry
		if entries, next, err = r.listPage(ctx, hc, tok, "?"+q.Encode()); err != nil {
			break
		}
		all = append(all, entries...)
		if next == "" {
			break
		}
		if page == maxListPages || next <= cursor || !sessionIDRE.MatchString(next) {
			err = failWith(exitFailed, "the gateway's list does not end")
			break
		}
		cursor = next
	}
	if err != nil && len(all) == 0 {
		return err
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].Start < all[j].Start })
	tw := tabwriter.NewWriter(r.stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "RECORDING\tSTART\tUSER\tNAMESPACE/POD\tDURATION\tSTATE\tNOTE")
	for _, e := range all {
		dur, notes := "-", []string{}
		if e.DurationSeconds != nil {
			dur = (time.Duration(*e.DurationSeconds) * time.Second).String()
		}
		if e.Own {
			notes = append(notes, "your own: another auditor must open it")
		}
		if !e.Readable {
			notes = append(notes, "its first piece cannot be read")
		}
		if e.Anomaly != "" {
			notes = append(notes, "does not look intact: "+e.Anomaly)
		}
		cells := []string{r.cfg.List + "/" + e.ID, e.Start, e.User, e.Namespace + "/" + e.Pod, dur, e.State, strings.Join(notes, "; ")}
		for i := range cells {
			cells[i] = printable(cells[i]) // tabs too: a value cannot add a column
		}
		fmt.Fprintln(tw, strings.Join(cells, "\t"))
	}
	if ferr := tw.Flush(); ferr != nil {
		return ferr
	}
	if err != nil {
		r.logf("THE LIST IS NOT WHOLE: a later page failed")
		return err
	}
	r.logf("%d recordings on %s (UTC); a list checks nothing, only opening a recording does", len(all), r.cfg.List)
	return nil
}

func (r *replayer) listPage(ctx context.Context, hc *http.Client, tok, query string) ([]recordingEntry, string, error) {
	resp, err := r.get(ctx, hc, tok, replayRoute+query, "application/json")
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxListBody+1))
	if err != nil {
		return nil, "", failWith(exitCut, "the list broke off: %v", err)
	}
	if len(b) > maxListBody {
		return nil, "", failWith(exitCut, "a page of the list is larger than %d bytes", maxListBody)
	}
	var page struct {
		Sessions []recordingEntry `json:"sessions"`
		Next     string           `json:"next_cursor"`
	}
	if json.Unmarshal(b, &page) != nil || page.Sessions == nil {
		return nil, "", failWith(exitFailed, "the gateway's list is not one this version can read")
	}
	return page.Sessions, page.Next, nil
}
