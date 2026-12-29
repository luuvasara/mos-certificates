package cert

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A local certificate put back is said and done with once, not every minute.
func TestLocalPutBackIsSaidOnce(t *testing.T) {
	f := newFake(t)
	f.Env.Addresses = func() ([]Address, error) { return []Address{{"br0", "192.168.1.10"}}, nil }
	_, err := f.UseLocal("192.168.1.10", false)
	must(t, err)
	f.mosGenerates()
	f.Env.Run("/etc/init.d/nginx", "restart")
	f.notes = nil
	must(t, f.Check())
	f.calls = nil
	must(t, f.Check())
	if len(f.notes) != 1 || len(f.calls) != 0 || f.state().Unproven != "" {
		t.Fatal(f.notes, f.calls, f.state().Unproven)
	}
}

// Chains that are wrong in themselves are refused, not offered as "unknown issuer".
func TestBrokenChainsAreRefused(t *testing.T) {
	strange := func(c *x509.Certificate) {
		c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Critical: true, Value: []byte{5, 0}}}
	}
	root := issue(t, "Test Root", true, nil, nil)
	for name, c := range map[string]struct{ mid, leaf []opt }{
		"an extension nobody knows": {leaf: []opt{strange}},
		"an issuer not yet valid":   {mid: []opt{valid(2*day, 900*day)}},
		"an issuer for clients only": {mid: []opt{func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}}},
		"a name the issuer may not sign": {mid: []opt{func(c *x509.Certificate) {
			c.PermittedDNSDomains, c.PermittedDNSDomainsCritical = []string{"example.com"}, true
		}}},
	} {
		mid := issue(t, "Test Intermediate", true, &root, nil, c.mid...)
		leaf := issue(t, "nas.example.org", false, &mid, nil, append(c.leaf, names("nas.example.org"))...)
		for how, o := range map[string]CheckOptions{
			"root known":     {Now: now, Roots: pool(root)},
			"root given":     {Now: now},
			"root not known": {Now: now},
		} {
			in := [][]byte{join(leaf.pem(), mid.pem()), leaf.keyPEM(t)}
			if how == "root given" {
				in = append(in, root.pem())
			}
			r, _ := Check(in, o)
			if r.OK {
				t.Errorf("%s, %s: taken: %v", name, how, r.Warnings)
			}
			if name == "an issuer not yet valid" && !strings.Contains(strings.Join(r.Errors, " "), "only begins on") {
				t.Errorf("%s: the date is not named: %v", how, r.Errors)
			}
		}
	}
	// Control: the same chain without a fault is taken in all three.
	mid := issue(t, "Test Intermediate", true, &root, nil)
	leaf := issue(t, "nas.example.org", false, &mid, nil, names("nas.example.org"))
	for _, in := range [][][]byte{{join(leaf.pem(), mid.pem()), leaf.keyPEM(t)}, {join(leaf.pem(), mid.pem(), root.pem()), leaf.keyPEM(t)}} {
		if r, _ := Check(in, CheckOptions{Now: now}); !r.OK {
			t.Error("control", r.Errors)
		}
	}
}

// The way back reaches an nginx the pid file does not know, too.
func TestRollBackReachesAStrayMaster(t *testing.T) {
	f := newFake(t)
	before := string(f.file("nginx.crt"))
	hups := 0
	f.Env.HupStray = func() (bool, error) {
		hups++
		if hups > 1 { // the first time nginx does not take the new one
			b, err := os.ReadFile(filepath.Join(f.Live, "nginx.crt"))
			must(t, err)
			f.served = b
		} else {
			f.served = pairFor(t, "stale.example.org").Chain
			f.deafness = true // MOS's script reaches no process from here on
		}
		return true, nil
	}
	err := f.Install(pairFor(t, "nas.example.org"), ModeOwn)
	if err == nil || !strings.Contains(err.Error(), "The old certificate is back") || string(f.served) != before {
		t.Fatal(err, hups, f.servedCN())
	}
}

// The last write of the state fails: the old certificate, choice and stored keys stay.
func TestTheLastStateWriteFails(t *testing.T) {
	f := newFake(t)
	must(t, f.Install(pairFor(t, "old.example.org"), ModeOwn))
	s := f.state()
	s.Mode = ModeFetch
	must(t, f.saveState(s))
	must(t, f.keep(fetchFile, Pair{}))
	block := f.kept("state.json.new")
	saved := step
	defer func() { step = saved }()
	step = func(n string) {
		if n == "written" {
			must(t, os.Mkdir(block, 0o700))
		}
	}
	err := f.Install(pairFor(t, "new.example.org"), ModeOwn)
	if _, e := os.Stat(f.kept(fetchFile)); e != nil {
		t.Error("the stored keys are gone", e)
	}
	cur, _, _ := f.readKept("current.pem")
	leaf, _ := leafOf(cur.Chain)
	if err == nil || f.servedCN() != "old.example.org" || leaf.Subject.CommonName != "old.example.org" || f.state().Mode != ModeFetch {
		t.Fatal(err, f.servedCN(), leaf.Subject.CommonName, f.state().Mode)
	}
}

// A repair whose write is cut short: nginx gets a pair that belongs together, and
// the next minute after the fault is gone finishes it.
func TestRepairWithAWriteThatFails(t *testing.T) {
	f := newFake(t)
	must(t, f.Install(pairFor(t, "nas.example.org"), ModeOwn))
	must(t, os.WriteFile(filepath.Join(f.SSL, "nginx.crt"), nil, 0o600))
	block := filepath.Join(f.SSL, "nginx.crt.new")
	must(t, os.MkdirAll(filepath.Join(block, "not-empty"), 0o700)) // the check clears away empty leftovers
	if f.Check() == nil || f.servedCN() != "nas.example.org" {
		t.Fatal(f.servedCN(), f.notes)
	}
	must(t, os.RemoveAll(block))
	must(t, f.Check())
	if !f.consistent() || f.servedCN() != "nas.example.org" {
		t.Fatal(f.servedCN(), f.notes)
	}
}
