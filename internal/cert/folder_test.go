package cert

import (
	"os"
	"path/filepath"
	"testing"
)

// A folder that was only looked at is not the one the hourly check takes from:
// the page saves the folder's name to check it.
func TestACheckedFolderIsNotTakenWithoutUse(t *testing.T) {
	f := newFake(t)
	f.Env.Addresses = func() ([]Address, error) { return nil, nil }
	root, mid, leaf := chain(t, "nas.example.org")
	f.Env.Roots = pool(root)
	folder := func(l made) string {
		d := t.TempDir()
		must(t, os.WriteFile(filepath.Join(d, "fullchain.pem"), join(l.pem(), mid.pem()), 0o600))
		must(t, os.WriteFile(filepath.Join(d, "privkey.pem"), l.keyPEM(t), 0o600))
		return d
	}
	a := folder(leaf)
	b := folder(issue(t, "only looked at", false, &mid, nil, names("nas.example.org")))
	choose := func(d string) { must(t, os.WriteFile(f.Env.Settings, []byte(`{"folder":"`+d+`"}`), 0o600)) }
	choose(a)
	r, err := f.UseFolder("nas.example.org", false)
	must(t, err)
	if !r.OK {
		t.Fatalf("%+v", r)
	}
	choose(b)
	r, err = f.CheckFolder("nas.example.org")
	must(t, err)
	if !r.OK {
		t.Fatalf("%+v", r)
	}
	f.later(2)
	if f.servedCN() != "nas.example.org" {
		t.Fatal("taken without Use:", f.servedCN())
	}
	// A renewal in the folder in use still arrives, and Use moves to the other one.
	renewed := issue(t, "renewed", false, &mid, nil, names("nas.example.org"))
	must(t, os.WriteFile(filepath.Join(a, "fullchain.pem"), join(renewed.pem(), mid.pem()), 0o600))
	must(t, os.WriteFile(filepath.Join(a, "privkey.pem"), renewed.keyPEM(t), 0o600))
	f.later(4)
	if f.servedCN() != "renewed" {
		t.Fatal("the folder in use is not looked at:", f.servedCN(), f.notes)
	}
	_, err = f.UseFolder("nas.example.org", false)
	must(t, err)
	f.later(6)
	if f.servedCN() != "only looked at" {
		t.Fatal(f.servedCN(), f.notes)
	}
}
