package cert

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// MOS makes all three files again when one is missing (/etc/init.d/nginx).
const (
	liveCrt = "nginx.crt"
	liveKey = "nginx.key"
	liveCsr = "nginx.csr"
)

type files struct{ crt, key, csr []byte }

func (e *Env) readLive() files {
	read := func(n string) []byte {
		b, _ := os.ReadFile(filepath.Join(e.SSL, n))
		return b
	}
	return files{read(liveCrt), read(liveKey), read(liveCsr)}
}

// readKept gives the pair of a kept file, ex. current.pem: chain and key in one
// file, so that one rename replaces both.
func (e *Env) readKept(name string) (Pair, *x509.Certificate, bool) {
	b, err := readLimited(e.kept(name))
	if err != nil {
		return Pair{}, nil, false
	}
	var p Pair
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			p.Chain = append(p.Chain, pem.EncodeToMemory(block)...)
		} else {
			p.Key = append(p.Key, pem.EncodeToMemory(block)...)
		}
	}
	leaf, err := load(p)
	return p, leaf, err == nil
}

// blocks is what the PEM blocks of one kind hold: certificates, or everything else.
func blocks(b []byte, certificates bool) []byte {
	var out []byte
	for block, rest := pem.Decode(b); block != nil; block, rest = pem.Decode(rest) {
		if (block.Type == "CERTIFICATE") == certificates {
			out = append(out, block.Bytes...)
		}
	}
	return out
}

// wrote says whether what lies in MOS's files is the plugin's doing; only then is
// it replaced or removed without the person asking. A pair that loads is judged
// by its certificate. One that does not may be what a cut write of ours left: at
// least one file is what we put in, and the other is that too or a copy we kept.
func (e *Env) wrote(s State, f files) bool {
	cur, curLeaf, hasCur := e.readKept("current.pem")
	if leaf, err := load(Pair{Chain: f.crt, Key: f.key}); err == nil {
		return slices.Contains(s.Ours, Fingerprint(leaf)) || hasCur && Fingerprint(curLeaf) == Fingerprint(leaf)
	}
	if len(f.crt)+len(f.key) == 0 {
		return ours(s.Mode) // nothing there to lose
	}
	leaf, err := leafOf(f.crt)
	crtOurs := err == nil && slices.Contains(s.Ours, Fingerprint(leaf)) ||
		hasCur && len(f.crt) > 0 && bytes.Equal(blocks(f.crt, true), blocks(cur.Chain, true))
	keyOurs := hasCur && len(f.key) > 0 && bytes.Equal(blocks(f.key, false), blocks(cur.Key, false))
	crtKnown, keyKnown := crtOurs || len(f.crt) == 0, keyOurs || len(f.key) == 0
	for _, n := range []string{"previous.pem", "mos.pem"} {
		if p, _, ok := e.readKept(n); ok {
			crtKnown = crtKnown || bytes.Equal(blocks(f.crt, true), blocks(p.Chain, true))
			keyKnown = keyKnown || bytes.Equal(blocks(f.key, false), blocks(p.Key, false))
		}
	}
	return (crtOurs || keyOurs) && crtKnown && keyKnown
}

func (e *Env) keep(name string, p Pair) error {
	if err := os.MkdirAll(e.dir(), 0o700); err != nil {
		return err
	}
	return writeFile(e.kept(name), append(append([]byte{}, p.Chain...), p.Key...))
}

func (e *Env) rootCA() (*x509.Certificate, error) {
	b, err := os.ReadFile(filepath.Join(e.SSL, "root", "ca.crt"))
	if err != nil {
		return nil, err
	}
	return leafOf(b)
}

// signedByMOS: by MOS's root, which also signs what this plugin makes itself.
func (e *Env) signedByMOS(c *x509.Certificate) bool {
	root, err := e.rootCA()
	return err == nil && c.CheckSignatureFrom(root) == nil
}

// isMOS: made by MOS's own script, so it may be replaced by ours again.
func (e *Env) isMOS(c *x509.Certificate) bool {
	root, err := e.rootCA()
	return err == nil && c.Subject.CommonName == "MOSlocal" && c.CheckSignatureFrom(root) == nil
}

func csrFor(p Pair) ([]byte, error) {
	b, _ := pem.Decode(p.Key)
	if b == nil {
		return nil, errors.New("no key")
	}
	k := parseKey(b.Bytes)
	if k == nil {
		return nil, errors.New("key cannot be read")
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "MOS"}}, crypto.Signer(k))
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// writeLive replaces MOS's three files. All are written in full beside the old
// ones first, so that a full stick changes nothing.
func (e *Env) writeLive(f files) (err error) {
	set := []struct {
		name string
		b    []byte
	}{{liveCsr, f.csr}, {liveKey, f.key}, {liveCrt, f.crt}}
	var made []string
	defer func() {
		for _, m := range made {
			_ = os.Remove(m)
		}
	}()
	for _, s := range set {
		p := filepath.Join(e.SSL, s.name)
		if err := writeNew(p, s.b); err != nil {
			return fmt.Errorf("the stick cannot be written (is it full?): %w", err)
		}
		made = append(made, p+".new")
	}
	for _, s := range set {
		step("before-" + s.name)
		p := filepath.Join(e.SSL, s.name)
		if err := os.Rename(p+".new", p); err != nil {
			return err
		}
	}
	syncDir(e.SSL)
	return nil
}

func (e *Env) copyLive(f files) error {
	if err := os.MkdirAll(e.Live, 0o700); err != nil {
		return err
	}
	return errors.Join(os.WriteFile(filepath.Join(e.Live, liveKey), f.key, 0o600),
		os.WriteFile(filepath.Join(e.Live, liveCrt), f.crt, 0o644))
}

func lastLine(s string) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	return l[len(l)-1]
}

// apply makes nginx serve the files and proves it by fetching the page.
func (e *Env) apply(f files) error {
	if _, err := leafOf(f.crt); err != nil {
		return err
	}
	if err := e.copyLive(f); err != nil {
		return err
	}
	addr, on := e.HTTPS()
	if !on {
		return nil // HTTPS is switched off in MOS: stored for when it is on
	}
	if out, err := e.Run("nginx", "-t"); err != nil {
		if lastLine(out) != "" {
			err = errors.New(lastLine(out))
		}
		return fmt.Errorf("nginx does not accept it: %w", err)
	}
	action := "reload"
	if !e.Running() {
		action = "start"
	}
	// A reload by MOS's script reaches only the process in the pid file.
	hupped := false
	if action == "reload" && e.HupStray != nil {
		var err error
		if hupped, err = e.HupStray(); err != nil {
			return fmt.Errorf("nginx could not be told to reload: %w", err)
		}
	}
	if !hupped {
		if out, err := e.Run("/etc/init.d/nginx", action); err != nil {
			// MOS's script says nothing when nginx does not start.
			if lastLine(out) != "" {
				err = errors.New(lastLine(out))
			}
			return fmt.Errorf("nginx %s failed (its log: /var/log/nginx/error.log): %w", action, err)
		}
	}
	want, got := chainOf(f.crt), "nothing"
	for end := time.Now().Add(e.Wait); ; time.Sleep(200 * time.Millisecond) {
		c, err := e.Served(addr)
		if err == nil && chainPrint(c) == want {
			return nil
		}
		if err != nil {
			got = err.Error()
		} else {
			got = "another certificate or chain, " + certName(c[0])
		}
		if !time.Now().Before(end) {
			return fmt.Errorf("after the %s the page at %s does not show the new certificate (%s)", action, addr, got)
		}
	}
}

// Install puts a checked pair into MOS's files and nginx. On any failure the old
// ones are put back.
func (e *Env) Install(p Pair, mode string) error {
	leaf, err := load(p)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(e.dir(), 0o700); err != nil {
		return fmt.Errorf("the stick cannot be written: %w", err)
	}
	old := e.readLive()
	oldPair := Pair{Chain: old.crt, Key: old.key}
	if oldLeaf, err := load(oldPair); err == nil {
		if err := e.keep("previous.pem", oldPair); err != nil {
			return fmt.Errorf("the old certificate could not be kept, so nothing was changed: %w", err)
		}
		if e.isMOS(oldLeaf) {
			if err := e.keep("mos.pem", oldPair); err != nil {
				return fmt.Errorf("MOS's certificate could not be kept, so nothing was changed: %w", err)
			}
		}
	}
	csr := old.csr
	if len(csr) == 0 {
		if csr, err = csrFor(p); err != nil {
			return err
		}
	}
	s := e.state()
	fp := Fingerprint(leaf)
	if !slices.Contains(s.Ours, fp) {
		s.Ours = append(s.Ours, fp)
		s.Ours = s.Ours[max(0, len(s.Ours)-8):]
	}
	// Remembered before the files change: after a cut the check must know it is ours.
	if err := e.saveState(s); err != nil {
		return fmt.Errorf("the stick cannot be written, so nothing was changed: %w", err)
	}
	oldCurrent, _, hadCurrent := e.readKept("current.pem")
	if err := e.keep("current.pem", p); err != nil {
		return fmt.Errorf("the stick cannot be written, so nothing was changed: %w", err)
	}
	step("kept")
	back := func(cause error) error {
		// Memory first: it works with a full or missing stick.
		err := e.copyLive(old)
		if len(old.crt) > 0 {
			err = errors.Join(err, e.writeLive(old))
		}
		if hadCurrent {
			err = errors.Join(err, e.keep("current.pem", oldCurrent))
		} else {
			err = errors.Join(err, removeIfThere(e.kept("current.pem")))
		}
		if _, on := e.HTTPS(); on && e.Running() {
			// The same way as forward: it reaches an nginx without pid file and
			// looks at what is served. Old files that do not load are only reloaded.
			if _, bad := load(oldPair); bad == nil {
				err = errors.Join(err, e.apply(old))
			} else {
				_, rerr := e.Run("/etc/init.d/nginx", "reload")
				err = errors.Join(err, rerr)
			}
		}
		if err != nil {
			return fmt.Errorf("%w. Putting the old certificate back also had a problem: %v", cause, err)
		}
		return fmt.Errorf("%w. The old certificate is back", cause)
	}
	next := files{p.Chain, p.Key, csr}
	if err := e.writeLive(next); err != nil {
		return back(err)
	}
	step("written")
	if err := e.apply(next); err != nil {
		return back(err)
	}
	s.Mode, s.Noticed, s.Unproven, s.Lost = mode, nil, "", false
	if mode != ModeFetch {
		s.FetchTried, s.FetchOK, s.FetchFails, s.FetchProblem = time.Time{}, time.Time{}, 0, ""
	}
	// Until this write the state on the stick names the old choice.
	if err := e.saveState(s); err != nil {
		return back(err)
	}
	// A key that can fetch a private key is not kept for something no longer used.
	if mode != ModeFetch {
		return removeIfThere(e.kept(fetchFile))
	}
	return nil
}

func removeIfThere(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// RestoreMOS goes back to MOS's own certificate, and deletes the copies of the
// private key that is taken out of use.
func (e *Env) RestoreMOS() error {
	p, leaf, ok := e.readKept("mos.pem")
	root, err := e.rootCA()
	if ok && err == nil && e.Now().Before(leaf.NotAfter) && leaf.CheckSignatureFrom(root) == nil {
		if err := e.Install(p, ModeMOS); err != nil {
			return err
		}
	} else {
		// No usable copy: without the files MOS makes new ones when nginx starts.
		s := e.state()
		s.Mode, s.Lost = ModeMOS, false
		if err := e.saveState(s); err != nil {
			return err
		}
		for _, n := range []string{liveCrt, liveKey, liveCsr} {
			if err := removeIfThere(filepath.Join(e.SSL, n)); err != nil {
				return err
			}
		}
		if err := e.regenerate(); err != nil {
			return err
		}
	}
	s := e.state()
	s.Ours, s.Noticed, s.FolderProblem, s.Unproven = nil, nil, "", ""
	s.FetchTried, s.FetchOK, s.FetchFails, s.FetchProblem = time.Time{}, time.Time{}, 0, ""
	return errors.Join(removeIfThere(e.kept("current.pem")), removeIfThere(e.kept("previous.pem")), removeIfThere(e.kept(fetchFile)), e.saveState(s))
}

// regenerate has MOS make new files in place of the removed ones.
func (e *Env) regenerate() error {
	if _, on := e.HTTPS(); !on {
		return nil // MOS makes them when HTTPS is switched on
	}
	// restart tests the configuration first, which fails with the broken copy
	// nginx did not start with; start does not.
	action := "restart"
	if !e.Running() {
		action = "start"
	}
	if out, err := e.Run("/etc/init.d/nginx", action); err != nil {
		return fmt.Errorf("nginx %s failed: %s", action, lastLine(out))
	}
	if f := e.readLive(); !bytes.HasPrefix(f.crt, []byte("-----BEGIN")) {
		return errors.New("MOS did not make a new certificate")
	}
	return nil
}

// Remove is for uninstalling: MOS's own certificate again in place of ours, and
// no kept key left behind. A certificate something else put there stays.
func (e *Env) Remove() error {
	if s := e.state(); (ours(s.Mode) || s.Lost) && e.wrote(s, e.readLive()) {
		if err := e.RestoreMOS(); err != nil {
			return err
		}
	}
	return errors.Join(os.RemoveAll(e.dir()), os.RemoveAll(e.RunDir))
}
