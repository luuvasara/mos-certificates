package cert

import (
	"crypto/x509"
	"slices"
	"strings"
	"testing"
)

func own(t *testing.T) *fake {
	f := newFake(t)
	must(t, f.Install(pairFor(t, "nas.example.org"), ModeOwn))
	f.notes = nil
	return f
}

// MOS's script signs a new certificate over whatever request is on the stick: the
// check had put ours there while the script was at work (seen with the real script,
// lab/recreate.sh).
func TestMOSSignedOurRequest(t *testing.T) {
	f := own(t)
	f.mosSignsOurs()
	must(t, f.Check())
	if f.servedCN() != "nas.example.org" || f.state().Mode != ModeOwn {
		t.Fatal(f.servedCN(), f.state().Mode, f.notes)
	}
	// That mix holds our key: it is not kept as MOS's own.
	if mos, _, ok := f.readKept("mos.pem"); ok {
		if cur, _, _ := f.readKept("current.pem"); string(mos.Key) == string(cur.Key) {
			t.Fatal("our key was kept as MOS's")
		}
	}
}

func TestCheckLeavesMOSScriptAlone(t *testing.T) {
	f := own(t)
	f.mosGenerates()
	f.calls = nil
	before := string(f.file("nginx.crt"))
	f.Env.Busy = func() bool { return true }
	must(t, f.Check())
	if len(f.calls) != 0 || string(f.file("nginx.crt")) != before || len(f.notes) != 0 {
		t.Fatal(f.calls, f.notes)
	}
}

// Put back is said only once nginx is seen serving it; until then every minute tries.
func TestPutBackIsProven(t *testing.T) {
	f := own(t)
	f.mosGenerates()
	f.Env.Run("/etc/init.d/nginx", "restart")
	f.deafness = true
	_ = f.Check()
	said := func() bool {
		return slices.ContainsFunc(f.notes, func(n string) bool { return strings.Contains(n, "Yours was put back") })
	}
	if said() {
		t.Fatal("said before it was seen")
	}
	// nginx stopped meanwhile, and no pid: the next minute still sees to it.
	f.running, f.deafness = false, false
	must(t, f.Check())
	if f.servedCN() != "nas.example.org" || !said() {
		t.Fatal(f.servedCN(), f.notes)
	}
	f.notes = nil
	must(t, f.Check())
	if len(f.notes) != 0 {
		t.Fatal("told twice", f.notes)
	}
}

// Something serves another certificate although no pid file says nginx runs.
func TestServedCorrectedWithoutPidFile(t *testing.T) {
	f := own(t)
	other := pairFor(t, "stale.example.org")
	f.served, f.running = other.Chain, false
	f.Env.Served = servedAlways(f)
	f.calls = nil
	must(t, f.Check())
	if f.servedCN() != "nas.example.org" {
		t.Fatal(f.servedCN(), f.calls)
	}
}

// servedAlways: something listens on the port, whether or not the pid file knows it.
func servedAlways(f *fake) func(string) ([]*x509.Certificate, error) {
	served := f.Env.Served
	return func(a string) ([]*x509.Certificate, error) {
		was := f.running
		f.running = true
		defer func() { f.running = was }()
		return served(a)
	}
}

// A master the pid file does not know is told to reload, since the script cannot.
func TestStrayMasterIsReloaded(t *testing.T) {
	f := own(t)
	hupped := false
	f.Env.HupStray = func() (bool, error) {
		hupped = true
		f.served = f.file("nginx.crt")
		return true, nil
	}
	f.calls = nil
	must(t, f.Install(pairFor(t, "other.example.org"), ModeOwn))
	if !hupped || slices.Contains(f.calls, "nginx reload") {
		t.Fatal(hupped, f.calls)
	}
}
