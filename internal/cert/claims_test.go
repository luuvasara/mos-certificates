package cert

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Things the README says, not held by another test.

func TestLocalMadeAgainBeforeItEnds(t *testing.T) {
	f := newFake(t)
	f.Env.Addresses = func() ([]Address, error) { return []Address{{"br0", "192.168.1.10"}}, nil }
	_, err := f.UseLocal("192.168.1.10", false)
	must(t, err)
	first, _ := leafOf(f.served)
	at := func(before timeD) string {
		when := first.NotAfter.Add(-before)
		f.Env.Now = func() timeT { return when }
		must(t, f.Check())
		c, _ := leafOf(f.served)
		return Fingerprint(c)
	}
	if at(31*day) != Fingerprint(first) {
		t.Fatal("made again too early")
	}
	if at(29*day) == Fingerprint(first) {
		t.Fatal("not made again", f.notes)
	}
}

func TestLocalMadeAgainForANewRoot(t *testing.T) {
	f := newFake(t)
	f.Env.Addresses = func() ([]Address, error) { return []Address{{"br0", "192.168.1.10"}}, nil }
	_, err := f.UseLocal("192.168.1.10", false)
	must(t, err)
	root := issue(t, "MOS CA 2", true, nil, rsaKey(t, 2048))
	must(t, os.WriteFile(filepath.Join(f.SSL, "root/ca.crt"), root.pem(), 0o600))
	must(t, os.WriteFile(filepath.Join(f.SSL, "root/ca.key"), root.keyPEM(t), 0o600))
	f.notes = nil
	must(t, f.Check())
	c, _ := leafOf(f.served)
	if c.CheckSignatureFrom(root.cert) != nil || len(f.notes) != 1 || !strings.Contains(f.notes[0], "trust again") {
		t.Fatal(c.Issuer, f.notes)
	}
}

func TestAPfxOrBinaryFileIsNamedWithTheCommand(t *testing.T) {
	r := Report{}
	parse([][]byte{{0x30, 0x82, 0x01, 0x02}}, &r)
	if !strings.Contains(strings.Join(r.Errors, " "), "openssl pkcs12 -in my.pfx") {
		t.Fatalf("%+v", r)
	}
}
