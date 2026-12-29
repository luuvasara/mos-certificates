package cert

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const certAPIKey, keyAPIKey = "certKey0123456789abcd", "keyKey0123456789wxyz"

// manager stands in for Cert Warden v0.30.1, written from its download handlers:
// GET .../certificates/NAME and .../privatekeys/NAME, the key in X-API-Key, 401
// for a wrong one, 404 for an unknown name.
type manager struct {
	*httptest.Server
	chain, key []byte
	seen       []string // the keys it was sent
	redirect   string
}

func newManager(t *testing.T) *manager {
	m := &manager{}
	m.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("X-API-Key")
		m.seen = append(m.seen, got)
		if m.redirect != "" {
			http.Redirect(w, r, m.redirect+r.URL.Path, http.StatusTemporaryRedirect)
			return
		}
		want, body := certAPIKey, m.chain
		switch r.URL.Path {
		case "/certwarden/api/v1/download/certificates/nas":
		case "/certwarden/api/v1/download/privatekeys/nas":
			want, body = keyAPIKey, m.key
		default:
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if got != want {
			http.Error(w, "unauthorized "+got, http.StatusUnauthorized)
			return
		}
		_, _ = w.Write(body)
	}))
	m.Config.ErrorLog = log.New(io.Discard, "", 0)
	m.StartTLS()
	t.Cleanup(m.Close)
	return m
}

func (m *manager) ca() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.Certificate().Raw}))
}

func (m *manager) config() FetchConfig {
	base := m.URL + "/certwarden/api/v1/download/"
	return FetchConfig{CertURL: base + "certificates/nas", KeyURL: base + "privatekeys/nas", CertKey: certAPIKey, KeyKey: keyAPIKey, CA: m.ca()}
}

// ask puts the page's request where MOS's upload call puts it.
func (f *fake) ask(c FetchConfig) {
	f.t.Helper()
	d, err := f.Inbox()
	must(f.t, err)
	b, err := json.Marshal(c)
	must(f.t, err)
	must(f.t, os.WriteFile(filepath.Join(d, "upload-1"), b, 0o600))
}

func fetching(t *testing.T) (*fake, *manager, made, made) {
	f := newFake(t)
	m := newManager(t)
	root, mid, leaf := chain(t, "nas.example.org")
	f.Env.Roots = pool(root)
	f.Env.Addresses = func() ([]Address, error) { return nil, nil }
	m.chain, m.key = join(leaf.pem(), mid.pem()), leaf.keyPEM(t)
	f.ask(m.config())
	served := Fingerprint(f.cert(t))
	r, err := f.CheckFetch("nas.example.org")
	must(t, err)
	if _, kept := os.Stat(f.kept(fetchFile)); !r.OK || kept == nil || Fingerprint(f.cert(t)) != served {
		t.Fatalf("a look changes nothing: %+v", r)
	}
	r, err = f.UseFetch("nas.example.org", false)
	must(t, err)
	if !r.OK || f.state().Mode != ModeFetch || f.servedCN() != "nas.example.org" {
		t.Fatalf("%+v %+v", r, f.state())
	}
	return f, m, root, mid
}

func (f *fake) later(hours int) {
	f.t.Helper()
	f.Env.Now = func() timeT { return now.Add(timeD(hours) * hour) }
	must(f.t, f.Check())
}

func TestFetchTakesARenewalOnceADay(t *testing.T) {
	f, m, _, mid := fetching(t)
	asked := len(m.seen)
	f.later(23)
	if len(m.seen) != asked {
		t.Fatal("asked again within the day")
	}
	f.calls = nil
	f.later(25)
	if len(m.seen) != asked+2 || len(f.calls) != 0 {
		t.Fatalf("the same certificate: asked %d times, ran %v", len(m.seen)-asked, f.calls)
	}
	renewed := issue(t, "renewed", false, &mid, nil, names("nas.example.org"))
	m.chain, m.key = join(renewed.pem(), mid.pem()), renewed.keyPEM(t)
	f.later(50)
	if f.servedCN() != "renewed" || f.state().Mode != ModeFetch || len(f.notes) != 0 {
		t.Fatal(f.servedCN(), f.state(), f.notes)
	}
}

func TestFetchNothingIsInstalledWhenSomethingIsOff(t *testing.T) {
	f, m, root, mid := fetching(t)
	_, _, stranger := chain(t, "nas.example.org")
	good := m.config()
	for name, spoil := range map[string]struct {
		want  string
		spoil func()
	}{
		"key of another": {"does not belong", func() { m.key = stranger.keyPEM(t) }},
		"not PEM":        {"PEM", func() { m.chain = []byte("<html>sign in</html>") }},
		"too large":      {"larger than", func() { m.chain = make([]byte, fetchLimit+1) }},
		"ended": {"ended on", func() {
			old := issue(t, "x", false, &mid, nil, names("nas.example.org"), valid(-20*day, -day))
			m.chain, m.key = join(old.pem(), mid.pem()), old.keyPEM(t)
		}},
		"lost the name": {"no longer valid for nas.example.org", func() {
			o := issue(t, "x", false, &mid, nil, names("other.example.org"))
			m.chain, m.key = join(o.pem(), mid.pem()), o.keyPEM(t)
		}},
		"lost the chain": {"chain is not complete", func() {
			n := issue(t, "x", false, &mid, nil, names("nas.example.org"))
			m.chain, m.key = n.pem(), n.keyPEM(t)
		}},
		"no certificate yet": {"not found", func() {
			c := good
			c.CertURL += "x"
			must(t, f.keepFetch(c))
		}},
		"key refused": {"refused", func() {
			c := good
			c.KeyKey = "wrongwrongwrongwrong"
			must(t, f.keepFetch(c))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			keep, keepKey := m.chain, m.key
			defer func() { m.chain, m.key = keep, keepKey; must(t, f.keepFetch(good)) }()
			f.Env.Roots = pool(root)
			spoil.spoil()
			served := Fingerprint(f.cert(t))
			r, err := f.FetchNow()
			must(t, err)
			if r.OK || !strings.Contains(r.Message, spoil.want) || Fingerprint(f.cert(t)) != served {
				t.Errorf("want %q, got %+v", spoil.want, r)
			}
			// The other side's error text is not passed on: it could repeat the key.
			if b, _ := json.Marshal(r); strings.Contains(string(b), "Key0123") || strings.Contains(string(b), "wrongwrong") {
				t.Errorf("a key in the answer: %s", b)
			}
		})
	}
}

func (f *fake) cert(t *testing.T) *x509.Certificate {
	c, err := leafOf(f.served)
	must(t, err)
	return c
}

func TestFetchKeysStayWhereTheyBelong(t *testing.T) {
	f, m, _, _ := fetching(t)
	s, err := f.Status("nas.example.org")
	must(t, err)
	b, err := json.Marshal(s)
	must(t, err)
	if strings.Contains(string(b), certAPIKey) || strings.Contains(string(b), keyAPIKey) || strings.Contains(string(b), "PRIVATE KEY") {
		t.Fatalf("a secret in the status: %s", b)
	}
	if s.Fetch == nil || s.Fetch.CertKeyHint != "ends in abcd" || s.Fetch.KeyKeyHint != "ends in wxyz" {
		t.Fatalf("%+v", s.Fetch)
	}
	if st, err := os.ReadFile(f.kept("state.json")); err != nil || strings.Contains(string(st), "Key0123") {
		t.Fatal(err, string(st))
	}
	if info, err := os.Stat(f.kept(fetchFile)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal(err)
	}
	// Left empty: the stored key, for the same server.
	c := m.config()
	c.CertKey, c.KeyKey = "", ""
	f.ask(c)
	r, err := f.UseFetch("nas.example.org", false)
	must(t, err)
	if !r.OK {
		t.Fatalf("%+v", r)
	}
	// Never to another server.
	other := newManager(t)
	c = other.config()
	c.CertKey, c.KeyKey = "", ""
	f.ask(c)
	r, err = f.UseFetch("nas.example.org", false)
	must(t, err)
	if r.OK || len(other.seen) != 0 || !has(r.Errors, "needs its API key") {
		t.Fatalf("%+v %v", r, other.seen)
	}
	// Nor along a redirect.
	m.redirect = other.URL
	got, err := f.FetchNow()
	must(t, err)
	if got.OK || len(other.seen) != 0 || !strings.Contains(got.Message, "another server") {
		t.Fatalf("%+v %v", got, other.seen)
	}
}

func TestFetchOnlyVerifiedHTTPS(t *testing.T) {
	f := newFake(t)
	m := newManager(t)
	_, mid, leaf := chain(t, "nas.example.org")
	m.chain, m.key = join(leaf.pem(), mid.pem()), leaf.keyPEM(t)
	for name, change := range map[string]struct {
		want   string
		change func(*FetchConfig)
	}{
		"http":             {"https://", func(c *FetchConfig) { c.CertURL = "http" + strings.TrimPrefix(c.CertURL, "https") }},
		"a user in it":     {"https://", func(c *FetchConfig) { c.KeyURL = strings.Replace(c.KeyURL, "//", "//u:p@", 1) }},
		"unknown issuer":   {"certificate", func(c *FetchConfig) { c.CA = "" }},
		"a broken CA":      {"not PEM", func(c *FetchConfig) { c.CA = "nonsense" }},
		"a key with a gap": {"API key", func(c *FetchConfig) { c.CertKey = "a b" }},
	} {
		c := m.config()
		change.change(&c)
		m.seen = nil
		f.ask(c)
		r, err := f.UseFetch("nas.example.org", false)
		must(t, err)
		if r.OK || !has(r.Errors, change.want) || len(m.seen) != 0 {
			t.Errorf("%s: %+v, keys sent %v", name, r, m.seen)
		}
		if _, err := os.Stat(f.kept(fetchFile)); err == nil {
			t.Errorf("%s: stored although nothing was taken into use", name)
		}
	}
}

func TestFetchFailingForDays(t *testing.T) {
	f, m, _, _ := fetching(t)
	m.Close()
	for h := 25; h < 25+fetchFails-1; h++ {
		f.later(h)
	}
	if len(f.notes) != 0 || f.state().FetchFails != fetchFails-1 {
		t.Fatal("told too early, or not tried hourly", f.state().FetchFails, f.notes)
	}
	for h := 25 + fetchFails - 1; h < 200; h++ {
		f.later(h)
	}
	if len(f.notes) != 1 || !strings.Contains(f.notes[0], "failed for some days") {
		t.Fatal(f.notes)
	}
}

// Before network time a clock may say anything.
func TestFetchWaitsForAClock(t *testing.T) {
	f, m, _, _ := fetching(t)
	asked := len(m.seen)
	f.Env.Now = func() timeT { return now.AddDate(-30, 0, 0) }
	must(t, f.Check())
	if len(m.seen) != asked || f.state().FetchFails != 0 {
		t.Fatal("fetched with a clock that was never set", f.state())
	}
}

func TestFetchStopsWithTheChoice(t *testing.T) {
	for name, leave := range map[string]func(f *fake){
		"own":     func(f *fake) { must(f.t, f.Install(pairFor(f.t, "nas.example.org"), ModeOwn)) },
		"restore": func(f *fake) { must(f.t, f.RestoreMOS()) },
	} {
		f, _, _, _ := fetching(t)
		leave(f)
		if _, err := os.Stat(f.kept(fetchFile)); err == nil {
			t.Errorf("%s: the API keys are still stored", name)
		}
	}
}

// The manager serving an ended certificate is named as such, not as a mere TLS error.
func TestFetchManagerCertificateEnded(t *testing.T) {
	f := newFake(t)
	old := issue(t, "old", false, nil, nil, names("127.0.0.1"), valid(-20*day, -day))
	m := &manager{}
	m.Server = httptest.NewUnstartedServer(http.NotFoundHandler())
	pair, err := tls.X509KeyPair(old.pem(), old.keyPEM(t))
	must(t, err)
	m.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	m.Config.ErrorLog = log.New(io.Discard, "", 0)
	m.StartTLS()
	t.Cleanup(m.Close)
	c := m.config()
	c.CA = string(old.pem())
	f.ask(c)
	r, err := f.UseFetch("nas.example.org", false)
	must(t, err)
	if r.OK || !has(r.Errors, "has ended") || !has(r.Errors, "upload the files") {
		t.Fatalf("%+v", r)
	}
}
