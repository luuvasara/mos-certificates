package cert

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A chain and key nginx may well read and Go does not, ex. a brainpool curve.
var unread = Pair{Chain: []byte("-----BEGIN CERTIFICATE-----\nbm90IG9uZQ==\n-----END CERTIFICATE-----\n"),
	Key: []byte("-----BEGIN PRIVATE KEY-----\nbm90IG9uZQ==\n-----END PRIVATE KEY-----\n")}

func (f *fake) place(crt, key []byte) {
	for name, b := range map[string][]byte{"nginx.crt": crt, "nginx.key": key} {
		if b != nil {
			must(f.t, os.WriteFile(filepath.Join(f.SSL, name), b, 0o600))
		}
	}
}

func (f *fake) files3() [][]byte {
	return [][]byte{f.file("nginx.crt"), f.file("nginx.key"), f.file("nginx.csr")}
}

func (f *fake) same(before [][]byte) bool {
	return slices.EqualFunc(before, f.files3(), bytes.Equal)
}

// Files that do not load and that the plugin did not write are left as they are, and that is said once.
func TestFilesNotOursAreNeverReplaced(t *testing.T) {
	other := func(t *testing.T) Pair { return pairFor(t, "other.example.org") }
	for name, c := range map[string]struct {
		chosen bool
		damage func(*fake)
	}{
		"nothing chosen, a kind that cannot be read":     {false, func(f *fake) { f.place(unread.Chain, unread.Key) }},
		"nothing chosen, a copy by hand half done":       {false, func(f *fake) { f.place(other(f.t).Chain, nil) }},
		"ours in use, then a kind that cannot be read":   {true, func(f *fake) { f.place(unread.Chain, unread.Key) }},
		"ours in use, a copy by hand: certificate first": {true, func(f *fake) { f.place(other(f.t).Chain, nil) }},
		"ours in use, a copy by hand: key first":         {true, func(f *fake) { f.place(nil, other(f.t).Key) }},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			if c.chosen {
				must(t, f.Install(pairFor(t, "nas.example.org"), ModeOwn))
			}
			f.calls = nil
			c.damage(f)
			before := f.files3()
			must(t, f.Check())
			must(t, f.Check())
			if !f.same(before) || len(f.calls) != 0 {
				t.Errorf("the files were changed; calls %v", f.calls)
			}
			if len(f.notes) != 1 || !strings.Contains(f.notes[0], "leaves them as they are") {
				t.Errorf("notes %q", f.notes)
			}
		})
	}
}

// Without the kept copy nothing says a certificate put there later is ours.
func TestForeignCertificateWhenTheKeptCopyIsLost(t *testing.T) {
	f := newFake(t)
	must(t, f.Install(pairFor(t, "nas.example.org"), ModeOwn))
	other := pairFor(t, "other.example.org")
	f.place(other.Chain, other.Key)
	must(t, os.Remove(f.kept("current.pem")))
	must(t, f.Check())
	if f.state().Mode != ModeOther || !bytes.Equal(f.file("nginx.crt"), other.Chain) {
		t.Fatalf("mode %q, notes %v", f.state().Mode, f.notes)
	}
}

func TestRemoveLeavesACertificatePutThereByHand(t *testing.T) {
	for name, p := range map[string]func(*testing.T) Pair{
		"one that loads":  func(t *testing.T) Pair { return pairFor(t, "other.example.org") },
		"one that cannot": func(*testing.T) Pair { return unread },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			must(t, f.Install(pairFor(t, "nas.example.org"), ModeOwn))
			other := p(t)
			f.place(other.Chain, other.Key) // and no check ran since
			must(t, f.Remove())
			if !bytes.Equal(f.file("nginx.crt"), other.Chain) || !bytes.Equal(f.file("nginx.key"), other.Key) {
				t.Fatal("uninstalling replaced a certificate that is not the plugin's")
			}
		})
	}
}

// A damaged record is said and shown, not written over without a word.
func TestDamagedRecordIsReported(t *testing.T) {
	for name, content := range map[string]string{"cut off": `{"mode":"ow`, "empty": "", "not a record": `{"mode":"nonsense"}`} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			f.Addresses = func() ([]Address, error) { return nil, nil }
			p := pairFor(t, "nas.example.org")
			must(t, f.Install(p, ModeOwn))
			must(t, os.WriteFile(f.kept("state.json"), []byte(content), 0o600))
			before := f.files3()
			must(t, f.Check())
			must(t, f.Check())
			if !f.same(before) {
				t.Error("the files were changed")
			}
			if len(f.notes) != 1 || !strings.Contains(f.notes[0], "damaged") {
				t.Fatalf("notes %q", f.notes)
			}
			s, err := f.Status("")
			must(t, err)
			if !strings.Contains(strings.Join(s.Problems, " "), "damaged") {
				t.Errorf("the page does not say it: %q", s.Problems)
			}
			// Choosing again ends it.
			must(t, f.Install(p, ModeOwn))
			s, err = f.Status("")
			must(t, err)
			if s.Mode != ModeOwn || strings.Contains(strings.Join(s.Problems, " "), "damaged") {
				t.Errorf("after choosing again: %q %q", s.Mode, s.Problems)
			}
		})
	}
}

func TestRemoveAfterADamagedRecord(t *testing.T) {
	f := newFake(t)
	must(t, f.Install(pairFor(t, "nas.example.org"), ModeOwn))
	must(t, os.WriteFile(f.kept("state.json"), []byte("{"), 0o600))
	must(t, f.Check())
	must(t, f.Remove())
	if f.servedCN() != "MOSlocal" {
		t.Fatal("the plugin's certificate and key stay in use: ", f.servedCN())
	}
}

// The first certificate ever put in, cut between the key and the certificate: ours to repair.
func TestFirstInstallCutIsRepaired(t *testing.T) {
	f := newFake(t)
	saved := step
	defer func() { step = saved }()
	step = func(n string) {
		if n == "before-nginx.crt" {
			panic("cut")
		}
	}
	func() {
		defer func() { _ = recover() }()
		_ = f.Install(pairFor(t, "nas.example.org"), ModeOwn)
	}()
	step = saved
	f.running, f.served = false, nil
	if f.consistent() {
		t.Fatal("control: the files are still consistent")
	}
	must(t, f.Check())
	if !f.consistent() {
		t.Fatalf("not repaired: mode %q, notes %v", f.state().Mode, f.notes)
	}
}

// A certificate was chosen, and neither files nor kept copies are left: MOS makes new ones.
func TestNewOnesWhenNothingIsLeft(t *testing.T) {
	f := newFake(t)
	must(t, f.Install(pairFor(t, "nas.example.org"), ModeOwn))
	for _, n := range []string{"current.pem", "previous.pem", "mos.pem"} {
		must(t, removeIfThere(f.kept(n)))
	}
	for _, n := range []string{"nginx.crt", "nginx.key"} {
		must(t, os.Remove(filepath.Join(f.SSL, n)))
	}
	must(t, os.WriteFile(filepath.Join(f.Live, "nginx.crt"), nil, 0o600))
	f.running, f.served = false, nil
	must(t, f.Check())
	if !f.consistent() || f.servedCN() != "MOSlocal" || len(f.notes) != 1 {
		t.Fatalf("served %s, notes %v", f.servedCN(), f.notes)
	}
}
