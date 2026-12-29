package cert

// Fetching from a certificate manager: two https addresses that answer with PEM
// text when the right API key is sent. Written for Cert Warden
// (/certwarden/api/v1/download/certificates/NAME and .../privatekeys/NAME, header
// X-API-Key), and nothing here is particular to it.

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	fetchFile   = "fetch.json" // beside the kept keys: it can fetch them
	fetchEvery  = 24 * time.Hour
	fetchRetry  = time.Hour
	fetchFails  = 72 // tries in a row, an hour apart: three days, whatever the clock says
	fetchLimit  = 256 * 1024
	fetchWait   = 20 * time.Second
	earliestNow = 2026 // a clock before this has not been set yet
)

// FetchConfig is where to fetch from. The keys never leave this file and the
// request to their own address.
type FetchConfig struct {
	CertURL string `json:"cert_url"`
	KeyURL  string `json:"key_url"`
	CertKey string `json:"cert_api_key"`
	KeyKey  string `json:"key_api_key"`
	CA      string `json:"ca,omitempty"` // an own authority the manager's address is signed by
}

// FetchStatus is what the page may know of it.
type FetchStatus struct {
	CertURL     string    `json:"cert_url"`
	KeyURL      string    `json:"key_url"`
	CA          string    `json:"ca,omitempty"`
	CertKeyHint string    `json:"cert_key_hint"`
	KeyKeyHint  string    `json:"key_key_hint"`
	LastOK      time.Time `json:"last_ok,omitzero"`
	Problem     string    `json:"problem,omitempty"`
}

// FetchResult is the plain answer of "Fetch now".
type FetchResult struct {
	OK      bool   `json:"ok"`
	Changed bool   `json:"changed"`
	Message string `json:"message"`
}

// hint tells which key is stored without giving it away.
func hint(key string) string {
	if len(key) < 16 {
		return "stored"
	}
	return "ends in " + key[len(key)-4:]
}

func (e *Env) fetchConfig() (FetchConfig, error) {
	var c FetchConfig
	b, err := os.ReadFile(e.kept(fetchFile))
	if err == nil {
		err = json.Unmarshal(b, &c)
	}
	return c, err
}

func (e *Env) keepFetch(c FetchConfig) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writeFile(e.kept(fetchFile), b)
}

func httpsURL(what, s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return nil, fmt.Errorf("%s has to be a full address starting with https://, without a user name in it", what)
	}
	return u, nil
}

// complete checks what the page sent. An empty key means the stored one, and only
// for the server it was stored for: it is not sent anywhere new unasked.
func complete(c, old FetchConfig) (FetchConfig, error) {
	c.CertURL, c.KeyURL = strings.TrimSpace(c.CertURL), strings.TrimSpace(c.KeyURL)
	c.CertKey, c.KeyKey, c.CA = strings.TrimSpace(c.CertKey), strings.TrimSpace(c.KeyKey), strings.TrimSpace(c.CA)
	for _, f := range []struct {
		what, url, oldURL, oldKey string
		key                       *string
	}{{"The certificate address", c.CertURL, old.CertURL, old.CertKey, &c.CertKey}, {"The private key address", c.KeyURL, old.KeyURL, old.KeyKey, &c.KeyKey}} {
		u, err := httpsURL(f.what, f.url)
		if err != nil {
			return c, err
		}
		if *f.key == "" {
			if o, err := url.Parse(f.oldURL); err != nil || o.Host != u.Host || f.oldKey == "" {
				return c, fmt.Errorf("%s needs its API key (a stored key is used only for the server it was stored for)", f.what)
			}
			*f.key = f.oldKey
		}
		if len(*f.key) > 512 || strings.ContainsFunc(*f.key, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return c, fmt.Errorf("%s: that does not look like an API key", f.what)
		}
	}
	if c.CA != "" && (len(c.CA) > fetchLimit || !x509.NewCertPool().AppendCertsFromPEM([]byte(c.CA))) {
		return c, errors.New("the authority's certificate is not PEM text starting with -----BEGIN CERTIFICATE-----")
	}
	return c, nil
}

// client trusts the system's authorities and the one given, and follows a
// redirect only on the same server: the API key goes along with it.
func (e *Env) client(ca string) *http.Client {
	roots := x509.NewCertPool()
	if e.roots() != nil {
		roots = e.roots().Clone()
	}
	if ca != "" {
		roots.AppendCertsFromPEM([]byte(ca))
	}
	return &http.Client{
		Timeout:   fetchWait,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > 3 || r.URL.Scheme != "https" || r.URL.Host != via[0].URL.Host {
				return errors.New("it redirects to another server, where the API key is not sent")
			}
			return nil
		},
	}
}

func get(client *http.Client, what, address, key string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-API-Key", key)
	res, err := client.Do(req)
	if err != nil {
		var invalid x509.CertificateInvalidError
		if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
			return nil, fmt.Errorf("the certificate that %s is served with has ended (or this server's clock is wrong). "+
				"If the manager serves its page with the certificate it hands out, it has not switched to the renewed one: restart or renew it there, "+
				"or upload the files here by hand", req.URL.Host)
		}
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err
		}
		return nil, fmt.Errorf("%s cannot be fetched from %s: %w", what, req.URL.Host, err)
	}
	defer res.Body.Close()
	// The body of an error is not repeated: it is the other side's text.
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, fmt.Errorf("%s was refused: the API key is wrong, or download by API is switched off for it", what)
	case http.StatusNotFound:
		return nil, fmt.Errorf("%s was not found: check the name in the address, and that a certificate has been issued", what)
	default:
		return nil, fmt.Errorf("%s: %s answered with status %d", what, req.URL.Host, res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, fetchLimit+1))
	if err != nil {
		return nil, fmt.Errorf("%s was not received whole: %w", what, err)
	}
	if len(b) > fetchLimit {
		return nil, fmt.Errorf("%s is larger than 256 KiB: that is not a certificate", what)
	}
	return b, nil
}

func (e *Env) download(c FetchConfig) ([][]byte, error) {
	if e.Now().Year() < earliestNow {
		return nil, errors.New("this server's clock is not set yet")
	}
	client := e.client(c.CA)
	crt, err := get(client, "the certificate", c.CertURL, c.CertKey)
	if err != nil {
		return nil, err
	}
	key, err := get(client, "the private key", c.KeyURL, c.KeyKey)
	if err != nil {
		return nil, err
	}
	return [][]byte{crt, key}, nil
}

// request is what the page put into memory for use-fetch, if anything.
func (e *Env) request() (FetchConfig, bool, error) {
	var c FetchConfig
	in, err := e.uploaded()
	if err != nil || len(in) == 0 {
		return c, false, err
	}
	if len(in) != 1 || json.Unmarshal(in[0], &c) != nil {
		return c, false, errors.New("the page's request cannot be read: try again")
	}
	return c, true, nil
}

// fetched gets what the page's request, or else the stored one, points to, and checks it.
func (e *Env) fetched(inUse string) (FetchConfig, Report, Pair, error) {
	var p Pair
	old, oldErr := e.fetchConfig()
	c, sent, err := e.request()
	if err != nil {
		return c, Report{}, p, err
	}
	if !sent {
		if c, err = old, oldErr; err != nil {
			return c, Report{}, p, errors.New("nothing is set up to fetch from")
		}
	}
	var in [][]byte
	if c, err = complete(c, old); err == nil {
		in, err = e.download(c)
	}
	if err != nil {
		return c, Report{Errors: []string{sentence(err.Error())}, Warnings: []string{}, Notes: []string{}, Chain: []string{}}, p, nil
	}
	r, p := Check(in, e.options(inUse))
	return c, r, p, nil
}

// CheckFetch fetches and changes nothing.
func (e *Env) CheckFetch(inUse string) (Report, error) {
	_, r, _, err := e.fetched(inUse)
	return r, err
}

// UseFetch fetches, installs the pair and keeps fetching from there. Nothing is
// stored unless the pair is taken into use.
func (e *Env) UseFetch(inUse string, confirmed bool) (Report, error) {
	c, r, p, err := e.fetched(inUse)
	if err != nil || !r.OK || r.NeedsConfirm && !confirmed {
		return r, err
	}
	if err := e.Install(p, ModeFetch); err != nil {
		return r, err
	}
	if err := e.keepFetch(c); err != nil {
		return r, fmt.Errorf("the certificate is in use, but where to fetch it from could not be stored: %w", err)
	}
	s := e.state()
	s.FetchTried, s.FetchOK, s.FetchFails, s.FetchProblem = e.Now(), e.Now(), 0, ""
	return r, errors.Join(e.saveState(s), e.Discard())
}

func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:] + "."
}

// refetch asks the manager once and takes what changed. It notes in s how it went.
func (e *Env) refetch(s *State) FetchResult {
	s.FetchTried = e.Now()
	failed := func(text string) FetchResult {
		s.FetchFails++
		s.FetchProblem = text
		return FetchResult{Message: sentence(text) + " The present certificate stays in use."}
	}
	c, err := e.fetchConfig()
	if errors.Is(err, fs.ErrNotExist) {
		return failed("where to fetch from is not stored any more: enter it again")
	}
	if err != nil {
		return failed("where to fetch from cannot be read from the stick")
	}
	in, err := e.download(c)
	if err != nil {
		return failed(err.Error())
	}
	changed, problem := e.takeRenewal(in, ModeFetch)
	if problem != "" {
		return failed(problem)
	}
	if changed { // Install saved a state of its own
		latest := e.state()
		latest.FetchTried = s.FetchTried
		*s = latest
	}
	s.FetchOK, s.FetchFails, s.FetchProblem = e.Now(), 0, ""
	s.Noticed = slices.DeleteFunc(s.Noticed, func(k string) bool { return k == "fetch" })
	msg := "The manager has the same certificate as the one in use."
	if changed {
		msg = "A new certificate was fetched and is in use."
	}
	return FetchResult{OK: true, Changed: changed, Message: msg}
}

// due: once a day, hourly while it fails. A clock that was set back counts as due.
func (e *Env) due(s State) bool {
	every := fetchEvery
	if s.FetchFails > 0 {
		every = fetchRetry
	}
	d := e.Now().Sub(s.FetchTried)
	return e.Now().Year() >= earliestNow && (d >= every || d < -fetchRetry)
}

func (e *Env) refreshFetch(s *State) {
	if !e.due(*s) {
		return
	}
	r := e.refetch(s)
	if !r.OK && s.FetchFails >= fetchFails {
		e.once(s, "fetch", "Fetching the certificate has failed for some days: "+s.FetchProblem+". The present one stays in use.")
	}
}

// FetchNow is the button.
func (e *Env) FetchNow() (FetchResult, error) {
	s := e.state()
	if s.Mode != ModeFetch {
		return FetchResult{Message: "Fetching is not set up."}, nil
	}
	r := e.refetch(&s)
	return r, e.saveState(s)
}

// takeRenewal installs what a folder or a manager has now, if it differs. One
// that is faulty, or that lost a name the present one has, is not taken.
func (e *Env) takeRenewal(in [][]byte, mode string) (changed bool, problem string) {
	o := e.options("")
	o.Hosts = nil
	r, p := Check(in, o)
	if !r.OK {
		return false, strings.TrimSuffix(strings.Join(r.Errors, " "), ".")
	}
	if now, _, ok := e.readKept("current.pem"); ok {
		if old, err := leafOf(now.Chain); err == nil {
			next, err := leafOf(p.Chain)
			if err != nil || chainOf(p.Chain) == chainOf(now.Chain) {
				return false, ""
			}
			// Not worse than the one in use: that one may be of an authority this server does not know.
			if was, _ := Check([][]byte{now.Chain, now.Key}, o); r.Incomplete && (!was.Incomplete || len(r.Chain) < len(was.Chain)) {
				return false, "its chain is not complete (the file with the whole chain is often called fullchain.pem)"
			}
			for _, n := range Describe(old, e.Now()).Names {
				if next.VerifyHostname(n) != nil && !slices.Contains(next.DNSNames, n) {
					return false, "it is no longer valid for " + n
				}
			}
		}
	}
	if err := e.Install(p, mode); err != nil {
		return false, err.Error()
	}
	return true, ""
}
