package cert

// One step that fails does not stop the others: the certificate is still looked
// for where it comes from, and its end is still warned about.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func said(notes []string, part string) (n int) {
	for _, m := range notes {
		if strings.Contains(m, part) {
			n++
		}
	}
	return n
}

// shownWrong has nginx show something else and refuse its configuration.
func (f *fake) shownWrong() {
	f.served = pairFor(f.t, "something else").Chain
	f.failTest = true
	f.notes = nil
}

func TestTheEndIsWarnedAboutWhenNginxCannotBeReloaded(t *testing.T) {
	f := newFake(t)
	m := issue(t, "nas.example.org", false, nil, nil, names("nas.example.org"), valid(-day, 5*day))
	must(t, f.Install(Pair{Chain: m.pem(), Key: m.keyPEM(t)}, ModeOwn))
	f.shownWrong()
	for range 3 {
		if err := f.Check(); err == nil {
			t.Fatal("the failure is not given back")
		}
	}
	if said(f.notes, "does not show") != 1 || said(f.notes, "ends on") != 1 || len(f.notes) != 2 {
		t.Fatalf("%q", f.notes)
	}
	f.Env.Now = func() time.Time { return now.Add(6 * day) }
	if err := f.Check(); err == nil || said(f.notes, "has ended") != 1 {
		t.Fatalf("%v %q", err, f.notes)
	}
}

func TestTheFolderIsLookedAtWhenNginxCannotBeReloaded(t *testing.T) {
	f := newFake(t)
	f.Env.Addresses = func() ([]Address, error) { return nil, nil }
	root, mid, leaf := chain(t, "nas.example.org")
	f.Env.Roots = pool(root)
	d := t.TempDir()
	must(t, os.WriteFile(filepath.Join(d, "fullchain.pem"), join(leaf.pem(), mid.pem()), 0o600))
	must(t, os.WriteFile(filepath.Join(d, "privkey.pem"), leaf.keyPEM(t), 0o600))
	must(t, os.WriteFile(f.Env.Settings, []byte(`{"folder":"`+d+`"}`), 0o600))
	r, err := f.UseFolder("nas.example.org", false)
	must(t, err)
	if !r.OK {
		t.Fatalf("%+v", r)
	}
	must(t, os.Remove(filepath.Join(d, "privkey.pem")))
	f.shownWrong()
	f.Env.Now = func() time.Time { return now.Add(2 * time.Hour) }
	for range 2 {
		if err := f.Check(); err == nil {
			t.Fatal("the failure is not given back")
		}
	}
	if said(f.notes, "does not show") != 1 || said(f.notes, "from your folder was not taken") != 1 || len(f.notes) != 2 {
		t.Fatalf("%q", f.notes)
	}
}

func TestTheEndIsWarnedAboutWhenTheOwnCertificateCannotBeMade(t *testing.T) {
	f := newFake(t)
	address := "192.168.1.10"
	f.Env.Addresses = func() ([]Address, error) { return []Address{{"br0", address}}, nil }
	_, err := f.UseLocal(address, false)
	must(t, err)
	made, err := leafOf(f.file("nginx.crt"))
	must(t, err)
	must(t, os.Remove(filepath.Join(f.SSL, "root/ca.key")))
	address = "192.168.1.11"
	f.Env.Now = func() time.Time { return made.NotAfter.Add(-5 * day) }
	f.notes = nil
	for range 3 {
		if err := f.Check(); err == nil {
			t.Fatal("the failure is not given back")
		}
	}
	if said(f.notes, "could not be made again") != 1 || said(f.notes, "ends on") != 1 || len(f.notes) != 2 {
		t.Fatalf("%q", f.notes)
	}
}
