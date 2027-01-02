package cert

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fake is nginx: it serves what was in its folder at the last reload.
type fake struct {
	*Env
	t                  *testing.T
	served             []byte
	running            bool
	failTest, deafness bool
	calls              []string
	notes              []string
	silent             bool // MOS takes no notification
}

const conf = "server {\n    listen                  443 ssl;\n}\n"

func newFake(t *testing.T) *fake {
	d := t.TempDir()
	f := &fake{t: t, running: true}
	f.Env = &Env{SSL: filepath.Join(d, "ssl"), Live: filepath.Join(d, "etc"), NginxConf: filepath.Join(d, "nginx.conf"),
		RunDir: filepath.Join(d, "run"), Settings: filepath.Join(d, "settings.json"), SystemJSON: filepath.Join(d, "system.json"),
		Now:     func() timeT { return now },
		Roots:   pool(),
		Running: func() bool { return f.running },
		Notify: func(_, m, _ string) error {
			if f.silent {
				return errors.New("no notification service")
			}
			f.notes = append(f.notes, m)
			return nil
		},
	}
	f.Env.Run = func(name string, args ...string) (string, error) {
		call := filepath.Base(name) + " " + strings.Join(args, " ")
		f.calls = append(f.calls, call)
		switch call {
		case "nginx -t":
			if f.failTest {
				return "nginx: [emerg] made to fail", errors.New("exit 1")
			}
		case "nginx reload", "nginx start", "nginx restart":
			// As MOS's script: restart tests the configuration first, start and
			// restart make new files when one is missing and copy them.
			if call == "nginx restart" {
				if _, err := tls.LoadX509KeyPair(filepath.Join(f.Live, "nginx.crt"), filepath.Join(f.Live, "nginx.key")); err != nil {
					return "configuration test failed", err
				}
			}
			if call != "nginx reload" {
				for _, n := range []string{"nginx.crt", "nginx.key", "nginx.csr"} {
					if _, err := os.Stat(filepath.Join(f.SSL, n)); err != nil {
						f.mosGenerates()
						break
					}
				}
				for _, n := range []string{"nginx.crt", "nginx.key"} {
					must(f.t, os.WriteFile(filepath.Join(f.Live, n), f.file(n), 0o600))
				}
			}
			crt, _ := os.ReadFile(filepath.Join(f.Live, "nginx.crt"))
			key, _ := os.ReadFile(filepath.Join(f.Live, "nginx.key"))
			if _, err := tls.X509KeyPair(crt, key); err != nil {
				return "bad pair", err
			}
			f.running = true
			if !f.deafness {
				f.served = crt
			}
		}
		return "", nil
	}
	f.Env.Served = func(string) ([]*x509.Certificate, error) {
		if !f.running || f.served == nil {
			return nil, errors.New("connection refused")
		}
		var certs []*x509.Certificate
		for b, rest := pem.Decode(f.served); b != nil; b, rest = pem.Decode(rest) {
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, err
			}
			certs = append(certs, c)
		}
		return certs, nil
	}
	must(t, os.MkdirAll(filepath.Join(f.SSL, "root"), 0o700))
	must(t, os.MkdirAll(f.Live, 0o700))
	must(t, os.WriteFile(f.NginxConf, []byte(conf), 0o600))
	root := issue(t, "MOS CA", true, nil, rsaKey(t, 2048))
	must(t, os.WriteFile(filepath.Join(f.SSL, "root/ca.crt"), root.pem(), 0o600))
	must(t, os.WriteFile(filepath.Join(f.SSL, "root/ca.key"), root.keyPEM(t), 0o600))
	f.mosGenerates()
	f.Env.Run("/etc/init.d/nginx", "start")
	f.calls = nil
	return f
}

// mosSignsOurs: MOS's script signing the request that lies on the stick, which is ours.
func (f *fake) mosSignsOurs() {
	rc, _ := os.ReadFile(filepath.Join(f.SSL, "root/ca.crt"))
	rk, _ := os.ReadFile(filepath.Join(f.SSL, "root/ca.key"))
	c, err := tls.X509KeyPair(rc, rk)
	must(f.t, err)
	mine, err := tls.X509KeyPair(f.file("nginx.crt"), f.file("nginx.key"))
	must(f.t, err)
	ca := made{c.Leaf, c.PrivateKey.(signer)}
	l := issue(f.t, "nas.example.org", false, &ca, mine.PrivateKey.(signer), names("MOS.local"))
	must(f.t, os.WriteFile(filepath.Join(f.SSL, "nginx.crt"), l.pem(), 0o600))
}

// mosGenerates does what MOS's init script does on "recreate certificates".
func (f *fake) mosGenerates() {
	rc, _ := os.ReadFile(filepath.Join(f.SSL, "root/ca.crt"))
	rk, _ := os.ReadFile(filepath.Join(f.SSL, "root/ca.key"))
	c, err := tls.X509KeyPair(rc, rk)
	must(f.t, err)
	ca := made{c.Leaf, c.PrivateKey.(signer)}
	l := issue(f.t, "MOSlocal", false, &ca, nil, names("MOS.local"))
	for name, b := range map[string][]byte{"nginx.crt": l.pem(), "nginx.key": l.keyPEM(f.t), "nginx.csr": []byte("csr")} {
		must(f.t, os.WriteFile(filepath.Join(f.SSL, name), b, 0o600))
		must(f.t, os.WriteFile(filepath.Join(f.Live, name), b, 0o600))
	}
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *fake) file(name string) []byte {
	b, _ := os.ReadFile(filepath.Join(f.SSL, name))
	return b
}

func (f *fake) servedCN() string {
	c, err := leafOf(f.served)
	if err != nil {
		return err.Error()
	}
	return c.Subject.CommonName
}

func pairFor(t *testing.T, cn string) Pair {
	m := issue(t, cn, false, nil, nil, names(cn))
	return Pair{Chain: m.pem(), Key: m.keyPEM(t)}
}

// consistent: the three files MOS wants are there and belong together.
func (f *fake) consistent() bool {
	_, err := tls.X509KeyPair(f.file("nginx.crt"), f.file("nginx.key"))
	return err == nil && len(f.file("nginx.csr")) > 0
}

func TestInstall(t *testing.T) {
	f := newFake(t)
	before := f.file("nginx.crt")
	p := pairFor(t, "nas.example.org")
	must(t, f.Install(p, ModeOwn))
	if f.servedCN() != "nas.example.org" || !f.consistent() || !bytes.Equal(f.file("nginx.key"), p.Key) {
		t.Fatalf("served %s", f.servedCN())
	}
	if got := f.file("plugin-certificates/previous.pem"); !bytes.Contains(got, before) {
		t.Error("the old files were not kept")
	}
	if got := f.file("plugin-certificates/mos.pem"); !bytes.Contains(got, before) {
		t.Error("MOS's own certificate was not kept")
	}
	if f.state().Mode != ModeOwn {
		t.Error("mode", f.state().Mode)
	}
	want := "nginx -t|nginx reload"
	if got := strings.Join(f.calls, "|"); got != want {
		t.Errorf("calls %q, want %q (reload, not restart)", got, want)
	}
}

func TestInstallPutsTheOldOnesBack(t *testing.T) {
	for name, breakIt := range map[string]func(*fake){
		"nginx -t fails":              func(f *fake) { f.failTest = true },
		"the new one is not served":   func(f *fake) { f.deafness = true },
		"the stick cannot be written": func(f *fake) { must(f.t, os.Mkdir(filepath.Join(f.SSL, "nginx.crt.new"), 0o700)) },
		"the copy cannot be kept": func(f *fake) {
			must(f.t, os.MkdirAll(filepath.Join(f.SSL, "plugin-certificates/current.pem.new"), 0o700))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			before, key := f.file("nginx.crt"), f.file("nginx.key")
			served := f.servedCN()
			breakIt(f)
			if err := f.Install(pairFor(t, "nas.example.org"), ModeOwn); err == nil {
				t.Fatal("no error")
			}
			if !bytes.Equal(f.file("nginx.crt"), before) || !bytes.Equal(f.file("nginx.key"), key) || f.servedCN() != served {
				t.Errorf("not put back: serving %s", f.servedCN())
			}
			live, _ := os.ReadFile(filepath.Join(f.Live, "nginx.crt"))
			if !bytes.Equal(live, before) {
				t.Error("nginx's own folder still has the new one")
			}
			if m := f.state().Mode; m != ModeMOS {
				t.Error("mode", m)
			}
			if st, err := os.Stat(filepath.Join(f.SSL, "plugin-certificates/current.pem")); err == nil && !st.IsDir() {
				t.Error("the key that was not taken into use is kept on the stick")
			}
		})
	}
}

func TestHTTPSOff(t *testing.T) {
	f := newFake(t)
	must(t, os.WriteFile(f.NginxConf, []byte("server {\n listen 80;\n}\n"), 0o600))
	must(t, f.Install(pairFor(t, "nas.example.org"), ModeOwn))
	if len(f.calls) != 0 || !f.consistent() {
		t.Errorf("calls %v", f.calls)
	}
}

func TestCheckPutsOursBackAfterMOSRecreates(t *testing.T) {
	f := newFake(t)
	p := pairFor(t, "nas.example.org")
	must(t, f.Install(p, ModeOwn))
	f.mosGenerates()
	f.Env.Run("/etc/init.d/nginx", "reload")
	if f.servedCN() != "MOSlocal" {
		t.Fatal("control: MOS's certificate is not there", f.servedCN())
	}
	newMOS := f.file("nginx.crt")
	must(t, f.Check())
	if f.servedCN() != "nas.example.org" || !f.consistent() || len(f.notes) != 1 || !strings.Contains(f.notes[0], "MOS made new") {
		t.Fatalf("served %s, notes %v", f.servedCN(), f.notes)
	}
	if !bytes.Contains(f.file("plugin-certificates/mos.pem"), newMOS) {
		t.Error("the way back still leads to the old MOS certificate")
	}
}

func TestCheckHealsAHalfWrittenPair(t *testing.T) {
	for name, damage := range map[string]func(*fake){
		"a write cut after the new key": func(f *fake) {
			saved := step
			defer func() { step = saved }()
			step = func(n string) {
				if n == "before-nginx.crt" {
					panic("cut")
				}
			}
			defer func() { _ = recover() }()
			_ = f.Install(pairFor(f.t, "second.example.org"), ModeOwn)
		},
		"an empty certificate": func(f *fake) { must(f.t, os.WriteFile(filepath.Join(f.SSL, "nginx.crt"), nil, 0o600)) },
		"no key":               func(f *fake) { must(f.t, os.Remove(filepath.Join(f.SSL, "nginx.key"))) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			must(t, f.Install(pairFor(t, "first.example.org"), ModeOwn))
			damage(f)
			f.running, f.served = false, nil // what a start with such files gives
			if f.consistent() {
				t.Fatal("control: the files are still consistent")
			}
			want := "first.example.org"
			if cur, _, ok := f.readKept("current.pem"); ok {
				leaf, err := leafOf(cur.Chain)
				must(t, err)
				want = leaf.Subject.CommonName // what was chosen last
			}
			left := filepath.Join(f.SSL, "nginx.key.new")
			must(t, os.WriteFile(left, []byte("a key a cut write left"), 0o600))
			must(t, f.Check())
			if !f.consistent() || f.servedCN() != want || len(f.notes) != 1 {
				t.Fatalf("served %s, want %s, notes %v", f.servedCN(), want, f.notes)
			}
			if _, err := os.Stat(left); err == nil {
				t.Error("the left over key is still on the stick")
			}
		})
	}
}

// With nothing chosen the plugin wrote nothing: files that do not load stay.
func TestCheckLeavesBrokenFilesItDidNotWrite(t *testing.T) {
	f := newFake(t)
	must(t, os.WriteFile(filepath.Join(f.SSL, "nginx.crt"), nil, 0o600))
	key := f.file("nginx.key")
	must(t, f.Check())
	if len(f.calls) != 0 || !bytes.Equal(key, f.file("nginx.key")) || len(f.notes) != 1 {
		t.Fatalf("calls %v, notes %v", f.calls, f.notes)
	}
}

func TestCheckLeavesAServerWithoutChoiceAlone(t *testing.T) {
	for name, set := range map[string]func(*fake){
		"HTTPS off and no files": func(f *fake) {
			must(f.t, os.WriteFile(f.NginxConf, []byte("server {\n listen 80;\n}\n"), 0o600))
			for _, n := range []string{"nginx.crt", "nginx.key", "nginx.csr"} {
				must(f.t, os.Remove(filepath.Join(f.SSL, n)))
			}
		},
		"another one not yet loaded": func(f *fake) { f.served = pairFor(f.t, "older.example.org").Chain },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			set(f)
			before := f.file("nginx.crt")
			must(t, f.Check())
			if len(f.calls)+len(f.notes) != 0 || !bytes.Equal(before, f.file("nginx.crt")) || f.file("plugin-certificates/state.json") != nil {
				t.Errorf("calls %v, notes %v", f.calls, f.notes)
			}
		})
	}
}

func TestReloadThatWasCutOff(t *testing.T) {
	f := newFake(t)
	must(t, f.Install(pairFor(t, "nas.example.org"), ModeOwn))
	f.served = pairFor(t, "older.example.org").Chain
	must(t, f.Check())
	if f.servedCN() != "nas.example.org" {
		t.Fatal(f.servedCN())
	}
}

func TestCheckLeavesAForeignCertificate(t *testing.T) {
	f := newFake(t)
	must(t, f.Install(pairFor(t, "nas.example.org"), ModeOwn))
	other := pairFor(t, "other.example.org")
	must(t, os.WriteFile(filepath.Join(f.SSL, "nginx.crt"), other.Chain, 0o600))
	must(t, os.WriteFile(filepath.Join(f.SSL, "nginx.key"), other.Key, 0o600))
	must(t, f.Check())
	must(t, f.Check())
	if !bytes.Equal(f.file("nginx.crt"), other.Chain) || f.state().Mode != ModeOther || len(f.notes) != 1 {
		t.Fatalf("mode %s, notes %v", f.state().Mode, f.notes)
	}
}

func TestRestoreMOS(t *testing.T) {
	f := newFake(t)
	mos := f.file("nginx.crt")
	must(t, f.Install(pairFor(t, "nas.example.org"), ModeOwn))
	must(t, f.RestoreMOS())
	if !bytes.Equal(f.file("nginx.crt"), mos) || f.servedCN() != "MOSlocal" || f.state().Mode != ModeMOS {
		t.Fatalf("served %s", f.servedCN())
	}
	for _, n := range []string{"current.pem", "previous.pem"} {
		if f.file("plugin-certificates/"+n) != nil {
			t.Error(n, "still holds the private key that was taken out of use")
		}
	}
	// Without a kept copy, MOS makes a new one.
	must(t, f.Install(pairFor(t, "nas.example.org"), ModeOwn))
	must(t, os.Remove(filepath.Join(f.SSL, "plugin-certificates/mos.pem")))
	must(t, f.RestoreMOS())
	if f.servedCN() != "MOSlocal" {
		t.Fatal(f.servedCN())
	}
}

func TestRemove(t *testing.T) {
	f := newFake(t)
	must(t, f.Install(pairFor(t, "nas.example.org"), ModeOwn))
	must(t, f.Remove())
	if f.servedCN() != "MOSlocal" {
		t.Fatal(f.servedCN())
	}
	if _, err := os.Stat(f.dir()); !errors.Is(err, os.ErrNotExist) {
		t.Error("keys left behind", err)
	}
}

func TestExpiryNotice(t *testing.T) {
	f := newFake(t)
	m := issue(t, "nas.example.org", false, nil, nil, names("nas.example.org"), valid(-day, 40*day))
	must(t, f.Install(Pair{Chain: m.pem(), Key: m.keyPEM(t)}, ModeOwn))
	at := func(d int) {
		f.Env.Now = func() timeT { return now.Add(timeD(d) * day) }
		must(t, f.Check())
		must(t, f.Check())
	}
	for _, c := range []struct{ day, notes int }{{0, 0}, {20, 1}, {25, 1}, {34, 2}, {39, 3}, {41, 4}} {
		at(c.day)
		if len(f.notes) != c.notes {
			t.Fatalf("day %d: %d notes, want %d: %v", c.day, len(f.notes), c.notes, f.notes)
		}
	}
}

func TestFolder(t *testing.T) {
	f := newFake(t)
	dir := t.TempDir()
	root, mid, leaf := chain(t, "nas.example.org")
	f.Env.Roots = pool(root)
	put := func(l made) {
		must(t, os.WriteFile(filepath.Join(dir, "fullchain.pem"), join(l.pem(), mid.pem()), 0o600))
		must(t, os.WriteFile(filepath.Join(dir, "privkey.pem"), l.keyPEM(t), 0o600))
	}
	put(leaf)
	must(t, os.WriteFile(f.Env.Settings, []byte(`{"folder":"`+dir+`"}`), 0o600))
	r, err := f.UseFolder("nas.example.org", false)
	must(t, err)
	if !r.OK || f.servedCN() != "nas.example.org" || f.state().Mode != ModeFolder {
		t.Fatalf("%+v", r)
	}
	at := func(h int) {
		f.Env.Now = func() timeT { return now.Add(timeD(h) * hour) }
		must(t, f.Check())
	}
	renewed := issue(t, "renewed", false, &mid, nil, names("nas.example.org"))
	put(renewed)
	at(0)
	if f.servedCN() != "nas.example.org" {
		t.Error("looked again at once", f.servedCN())
	}
	at(2)
	if f.servedCN() != "renewed" {
		t.Fatal("the renewed certificate was not taken", f.servedCN(), f.notes)
	}
	// A renewal that loses a wildcard is not taken either.
	wild := issue(t, "wild", false, &mid, nil, names("nas.example.org", "*.example.org"))
	put(wild)
	at(3)
	put(renewed)
	at(5)
	if f.servedCN() != "wild" || len(f.notes) != 1 {
		t.Fatalf("served %s, notes %v", f.servedCN(), f.notes)
	}
	f.notes = nil
	// A renewal that loses the name is not taken, and is said once.
	put(issue(t, "wrong", false, &mid, nil, names("other.example.org")))
	at(7)
	at(9)
	if f.servedCN() != "wild" || len(f.notes) != 1 {
		t.Fatalf("served %s, notes %v", f.servedCN(), f.notes)
	}
}

func TestLocal(t *testing.T) {
	f := newFake(t)
	must(t, os.WriteFile(f.SystemJSON, []byte(`{"hostname":"nas","webui":{"local_dns_searchname":"example.org"}}`), 0o600))
	addr := []Address{{"br0", "192.168.1.10"}, {"docker0", "172.17.0.1"}, {"br0", "fe80::1"}, {"veth12", "10.9.9.9"}}
	f.Env.Addresses = func() ([]Address, error) { return addr, nil }
	must(t, os.WriteFile(f.Env.Settings, []byte(`{"extra_names":"files.example.org, 10.0.0.9"}`), 0o600))
	rep, err := f.UseLocal("192.168.1.10", false)
	must(t, err)
	c, _ := leafOf(f.served)
	for _, n := range []string{"nas", "nas.example.org", "nas.local", "localhost", "192.168.1.10", "127.0.0.1", "files.example.org", "10.0.0.9"} {
		if c.VerifyHostname(n) != nil {
			t.Errorf("missing %s: %+v", n, rep)
		}
	}
	for _, n := range []string{"172.17.0.1", "10.9.9.9", "fe80::1", "MOS.local"} {
		if c.VerifyHostname(n) == nil {
			t.Error("should not be in it:", n)
		}
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(f.file("root/ca.crt"))
	if _, err := c.Verify(x509.VerifyOptions{Roots: roots, DNSName: "nas.example.org", CurrentTime: now}); err != nil {
		t.Error("MOS's root does not vouch for it:", err)
	}
	// A new address: made again. An address that goes away: left alone.
	first := f.file("nginx.crt")
	addr = addr[1:]
	must(t, f.Check())
	if !bytes.Equal(f.file("nginx.crt"), first) {
		t.Error("made again although nothing is missing")
	}
	addr = append(addr, Address{"br0", "192.168.1.77"})
	must(t, f.Check())
	c, _ = leafOf(f.served)
	if c.VerifyHostname("192.168.1.77") != nil {
		t.Error("the new address is missing", f.notes)
	}
	if _, err := f.Wanted("bad name;rm"); err == nil {
		t.Error("a bad extra name was taken")
	}
}

// A notification MOS did not take is sent again, once, and is not counted as told.
func TestAFailedNotificationIsSentAgain(t *testing.T) {
	for name, happen := range map[string]func(f *fake){
		"the end is near": func(f *fake) {
			p := issue(f.t, "nas.example.org", false, nil, nil, names("nas.example.org"), valid(-day, 5*day))
			must(f.t, f.Install(Pair{Chain: p.pem(), Key: p.keyPEM(f.t)}, ModeOwn))
		},
		"put back after MOS made new ones": func(f *fake) {
			must(f.t, f.Install(pairFor(f.t, "nas.example.org"), ModeOwn))
			f.mosGenerates()
		},
		"something else wrote a certificate": func(f *fake) {
			must(f.t, f.Install(pairFor(f.t, "nas.example.org"), ModeOwn))
			p := pairFor(f.t, "other.example.org")
			for n, b := range map[string][]byte{"nginx.crt": p.Chain, "nginx.key": p.Key} {
				must(f.t, os.WriteFile(filepath.Join(f.SSL, n), b, 0o600))
				must(f.t, os.WriteFile(filepath.Join(f.Live, n), b, 0o600))
			}
			f.served = p.Chain
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			happen(f)
			f.silent = true
			must(t, f.Check())
			if len(f.notes) != 0 {
				t.Fatal("control: nothing can arrive yet", f.notes)
			}
			f.silent = false
			must(t, f.Check())
			if len(f.notes) != 1 {
				t.Fatal("not sent again", f.notes)
			}
			must(t, f.Check())
			if len(f.notes) != 1 {
				t.Fatal("sent twice", f.notes)
			}
		})
	}
}

// A renewal that lost its intermediate is not taken over one that was complete.
func TestFolderRenewalWithABrokenChain(t *testing.T) {
	f := newFake(t)
	dir := t.TempDir()
	root, mid, leaf := chain(t, "nas.example.org")
	f.Env.Roots = pool(root)
	put := func(key made, pems ...[]byte) {
		must(t, os.WriteFile(filepath.Join(dir, "fullchain.pem"), join(pems...), 0o600))
		must(t, os.WriteFile(filepath.Join(dir, "privkey.pem"), key.keyPEM(t), 0o600))
	}
	put(leaf, leaf.pem(), mid.pem())
	must(t, os.WriteFile(f.Env.Settings, []byte(`{"folder":"`+dir+`"}`), 0o600))
	r, err := f.UseFolder("nas.example.org", false)
	must(t, err)
	if !r.OK || f.servedCN() != "nas.example.org" {
		t.Fatalf("%+v", r)
	}
	renewed := issue(t, "renewed", false, &mid, nil, names("nas.example.org"))
	put(renewed, renewed.pem())
	for _, h := range []int{2, 4} {
		f.Env.Now = func() timeT { return now.Add(timeD(h) * hour) }
		must(t, f.Check())
	}
	if f.servedCN() != "nas.example.org" || len(f.notes) != 1 || !strings.Contains(f.notes[0], "chain") {
		t.Fatalf("served %s, notes %v", f.servedCN(), f.notes)
	}
}

// A fault that is still there at the next check is not told again.
func TestALastingFaultIsToldOnce(t *testing.T) {
	f := newFake(t)
	mos := f.served
	must(t, f.Install(pairFor(t, "nas.example.org"), ModeOwn))
	f.served, f.deafness = mos, true // nginx goes on showing another one
	for range 3 {
		if err := f.Check(); err == nil {
			t.Fatal("the fault passed unnoticed")
		}
	}
	if len(f.notes) != 1 {
		t.Fatalf("%d notes, want 1: %v", len(f.notes), f.notes)
	}
}

// A reload is proven by the whole chain: the same certificate with its
// intermediate added is not served as long as nginx sends the old answer.
func TestTheSameCertificateWithAnotherChain(t *testing.T) {
	f := newFake(t)
	_, mid, leaf := chain(t, "nas.example.org")
	must(t, f.Install(Pair{Chain: leaf.pem(), Key: leaf.keyPEM(t)}, ModeOwn))
	f.deafness = true
	if err := f.Install(Pair{Chain: join(leaf.pem(), mid.pem()), Key: leaf.keyPEM(t)}, ModeOwn); err == nil {
		t.Fatal("taken for served")
	}
}
