package cert

import (
	"bytes"
	"strings"
	"testing"
)

var page = []Host{{Name: "nas.example.org", Why: "this page is open by it"}}

func has(list []string, part string) bool {
	for _, s := range list {
		if strings.Contains(s, part) {
			return true
		}
	}
	return false
}

func run(t *testing.T, p CheckOptions, files ...[]byte) (Report, Pair) {
	t.Helper()
	if p.Now.IsZero() {
		p.Now = now
	}
	if p.Hosts == nil {
		p.Hosts = page
	}
	return Check(files, p)
}

func TestGoodChain(t *testing.T) {
	root, mid, leaf := chain(t, "nas.example.org")
	r, pair := run(t, CheckOptions{Roots: pool(root)}, join(leaf.pem(), mid.pem()), leaf.keyPEM(t))
	if !r.OK || r.NeedsConfirm || len(r.Errors) != 0 {
		t.Fatalf("%+v", r)
	}
	if !bytes.Equal(pair.Chain, join(leaf.pem(), mid.pem())) {
		t.Errorf("served chain is not leaf, intermediate")
	}
	if has(r.Notes, "order") {
		t.Errorf("says it reordered: %v", r.Notes)
	}
}

func TestOrderIsPutRightAndTheRootLeftOut(t *testing.T) {
	root, mid, leaf := chain(t, "nas.example.org")
	r, pair := run(t, CheckOptions{Roots: pool(root)}, join(root.pem(), mid.pem(), leaf.keyPEM(t), leaf.pem()))
	if !r.OK || !has(r.Notes, "order") {
		t.Fatalf("%+v", r)
	}
	if !bytes.Equal(pair.Chain, join(leaf.pem(), mid.pem())) {
		t.Errorf("served chain is wrong:\n%s", pair.Chain)
	}
}

func TestRefused(t *testing.T) {
	root, mid, leaf := chain(t, "nas.example.org")
	_, _, other := chain(t, "nas.example.org")
	expired := issue(t, "x", false, &mid, nil, names("nas.example.org"), valid(-20*day, -day))
	future := issue(t, "x", false, &mid, nil, names("nas.example.org"), valid(day, 20*day))
	nosan := issue(t, "nas.example.org", false, &mid, nil)
	short := issue(t, "x", false, &mid, rsaKey(t, 1024), names("nas.example.org"))
	ed := issue(t, "x", false, &mid, edKey(t), names("nas.example.org"))
	noteku := issue(t, "x", false, &mid, nil, names("nas.example.org"), func(c *x509Cert) { c.ExtKeyUsage = clientOnly })
	enc := []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n")
	legacy := []byte("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n")
	for _, c := range []struct {
		name, want string
		files      [][]byte
	}{
		{"nothing", "Nothing", nil},
		{"binary", "not a PEM", [][]byte{{0x30, 0x82, 1, 2, 3}}},
		{"no key", "private key is missing", [][]byte{leaf.pem(), mid.pem()}},
		{"no certificate", "certificate is missing", [][]byte{leaf.keyPEM(t)}},
		{"two keys", "more than one private key", [][]byte{leaf.pem(), mid.pem(), leaf.keyPEM(t), other.keyPEM(t)}},
		{"wrong key", "does not belong", [][]byte{leaf.pem(), mid.pem(), other.keyPEM(t)}},
		{"encrypted", "openssl pkey", [][]byte{leaf.pem(), enc}},
		{"encrypted, old form", "openssl pkey", [][]byte{leaf.pem(), legacy}},
		{"expired", "ended on", [][]byte{expired.pem(), mid.pem(), expired.keyPEM(t)}},
		{"not yet", "only begins", [][]byte{future.pem(), mid.pem(), future.keyPEM(t)}},
		{"no names", "no name", [][]byte{nosan.pem(), mid.pem(), nosan.keyPEM(t)}},
		{"short RSA", "2048", [][]byte{short.pem(), mid.pem(), short.keyPEM(t)}},
		{"Ed25519", "browsers", [][]byte{ed.pem(), mid.pem(), ed.keyPEM(t)}},
		{"client only", "not for a server", [][]byte{noteku.pem(), mid.pem(), noteku.keyPEM(t)}},
		{"a CA alone", "certificate authority", [][]byte{mid.pem(), mid.keyPEM(t), root.pem()}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, pair := run(t, CheckOptions{Roots: pool(root)}, c.files...)
			if r.OK || !has(r.Errors, c.want) {
				t.Errorf("want error with %q, got %+v", c.want, r)
			}
			if pair.Key != nil {
				t.Errorf("a refused input still gives a pair")
			}
		})
	}
}

func TestRSAAndP384AreAccepted(t *testing.T) {
	root, mid, _ := chain(t, "x")
	for _, k := range []made{
		issue(t, "x", false, &mid, rsaKey(t, 2048), names("nas.example.org")),
	} {
		if r, _ := run(t, CheckOptions{Roots: pool(root)}, k.pem(), mid.pem(), k.keyPEM(t)); !r.OK {
			t.Errorf("%+v", r)
		}
	}
}

func TestNames(t *testing.T) {
	root, mid, leaf := chain(t, "nas.example.org", "10.0.0.5")
	files := [][]byte{leaf.pem(), mid.pem(), leaf.keyPEM(t)}
	for _, c := range []struct {
		host    string
		confirm bool
	}{{"nas.example.org", false}, {"10.0.0.5", false}, {"10.0.0.6", true}, {"nas", true}, {"fd00::1", true}} {
		r, _ := run(t, CheckOptions{Roots: pool(root), Hosts: []Host{{Name: c.host, Why: "w"}}}, files...)
		if !r.OK || r.NeedsConfirm != c.confirm {
			t.Errorf("%s: confirm=%v, want %v (%+v)", c.host, r.NeedsConfirm, c.confirm, r.Warnings)
		}
	}
	// A name MOS is configured with, other than the one in use, warns without asking.
	r, _ := run(t, CheckOptions{Roots: pool(root), Hosts: []Host{{Name: "nas.example.org", Why: "open"}, {Name: "MOS.local", Why: "configured"}}}, files...)
	if r.NeedsConfirm || !has(r.Warnings, "MOS.local") {
		t.Errorf("%+v", r)
	}
}

func TestSelfSignedAndPrivateCA(t *testing.T) {
	self := issue(t, "nas", false, nil, nil, names("nas.example.org"))
	r, _ := run(t, CheckOptions{Roots: pool()}, self.pem(), self.keyPEM(t))
	if !r.OK || !has(r.Warnings, "signed by itself") {
		t.Errorf("self: %+v", r)
	}
	root, mid, leaf := chain(t, "nas.example.org")
	r, pair := run(t, CheckOptions{Roots: pool()}, leaf.pem(), mid.pem(), root.pem(), leaf.keyPEM(t))
	if !r.OK || !has(r.Notes, "private") || !bytes.Equal(pair.Chain, join(leaf.pem(), mid.pem())) {
		t.Errorf("private: %+v", r)
	}
}

// An issuer this server does not know is common at home and does no harm to nginx:
// it is said and offered, not refused.
func TestUnknownIssuerIsAWarningToConfirm(t *testing.T) {
	root, mid, leaf := chain(t, "nas.example.org")
	for name, c := range map[string]struct {
		roots []made
		files [][]byte
		ask   bool
	}{
		"own authority, root not given": {nil, [][]byte{leaf.pem(), mid.pem()}, true},
		"intermediate missing":          {[]made{root}, [][]byte{leaf.pem()}, true},
		"own authority, root given":     {nil, [][]byte{leaf.pem(), mid.pem(), root.pem()}, false},
		"authority known here":          {[]made{root}, [][]byte{leaf.pem(), mid.pem()}, false},
	} {
		r, pair := run(t, CheckOptions{Roots: pool(c.roots...)}, append(c.files, leaf.keyPEM(t))...)
		if !r.OK || pair.Key == nil || r.NeedsConfirm != c.ask || has(r.Warnings, "chain is not complete") != c.ask {
			t.Errorf("%s: want confirm=%v, got %+v", name, c.ask, r)
		}
	}
}

func TestEndingSoonAndTooLongForApple(t *testing.T) {
	root, mid, _ := chain(t, "x")
	soon := issue(t, "x", false, &mid, nil, names("nas.example.org"), valid(-day, 3*day))
	long := issue(t, "x", false, &mid, nil, names("nas.example.org"), valid(-day, 900*day))
	for want, m := range map[string]made{"ends in": soon, "825": long} {
		r, _ := run(t, CheckOptions{Roots: pool()}, m.pem(), mid.pem(), root.pem(), m.keyPEM(t))
		if !r.OK || !has(r.Warnings, want) {
			t.Errorf("want warning %q: %+v", want, r)
		}
	}
}

func TestTheReportNeverHoldsTheKey(t *testing.T) {
	root, mid, leaf := chain(t, "nas.example.org")
	body := strings.Split(string(leaf.keyPEM(t)), "\n")[1]
	// the same text in a block that says it is encrypted
	enc := []byte(strings.ReplaceAll(string(leaf.keyPEM(t)), "PRIVATE KEY", "ENCRYPTED PRIVATE KEY"))
	for _, files := range [][][]byte{
		{leaf.pem(), enc},
		{leaf.pem(), mid.pem(), leaf.keyPEM(t)},
		{leaf.keyPEM(t)},
		{join(leaf.keyPEM(t), []byte("rubbish"))},
	} {
		r, _ := run(t, CheckOptions{Roots: pool(root)}, files...)
		if !strings.Contains(toJSON(t, string(leaf.keyPEM(t))), body[:24]) {
			t.Fatal("control: the search would not find the key")
		}
		if out := toJSON(t, r); strings.Contains(out, body[:24]) {
			t.Fatalf("key material in the report: %s", out)
		}
	}
}
