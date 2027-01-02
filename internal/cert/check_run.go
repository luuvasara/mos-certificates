package cert

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// What MOS did not take, to be sent at the next check. It holds no secret.
type held struct {
	Message  string `json:"message"`
	Priority string `json:"priority"`
}

// notify tells MOS, or keeps the message for later. False: neither worked.
func (e *Env) notify(message, priority string) bool {
	if e.Notify("Certificates", message, priority) == nil {
		return true
	}
	list := e.held()
	if m := (held{message, priority}); !slices.Contains(list, m) {
		list = append(list, m)
	}
	return e.hold(list[max(0, len(list)-20):]) == nil
}

func (e *Env) held() []held {
	var list []held
	if b, err := os.ReadFile(e.kept("pending.json")); err == nil {
		_ = json.Unmarshal(b, &list) // unreadable: nothing to send
	}
	return list
}

func (e *Env) hold(list []held) error {
	if len(list) == 0 {
		return removeIfThere(e.kept("pending.json"))
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(e.dir(), 0o700); err != nil {
		return err
	}
	return writeFile(e.kept("pending.json"), b)
}

// resend sends what waits. The stick is written only when something got through.
func (e *Env) resend() error {
	list := e.held()
	left := slices.DeleteFunc(slices.Clone(list), func(m held) bool { return e.Notify("Certificates", m.Message, m.Priority) == nil })
	if len(left) == len(list) {
		return nil
	}
	return e.hold(left)
}

func (e *Env) roots() *x509.CertPool { return e.Roots }

// once notifies the first time only, per key.
func (e *Env) once(s *State, key, message string) {
	if !slices.Contains(s.Noticed, key) && e.notify(message, "alert") {
		s.Noticed = append(s.Noticed, key)
	}
}

// Check runs every minute and at start: it repairs files that would keep nginx
// from starting, puts ours back after MOS made new ones, renews what is renewed
// here, and warns before the certificate ends. It holds the lock.
func (e *Env) Check() error {
	// In the middle of "Recreate certificates" or a restart the files are half
	// made: whatever is done now is undone or mixed up. The next minute will do.
	if e.Busy != nil && e.Busy() {
		return nil
	}
	e.sweep()
	if err := e.resend(); err != nil {
		return err
	}
	s := e.state()
	if s.Lost && !slices.Contains(s.Noticed, "lost") {
		e.once(&s, "lost", lostRecord)
		if err := e.saveState(s); err != nil {
			return err
		}
	}
	f := e.readLive()
	_, on := e.HTTPS()
	// Nothing chosen here, and nothing for nginx to start with: that is MOS's business.
	if !ours(s.Mode) && s.Mode != ModeOther && (!on || len(f.crt)+len(f.key) == 0) {
		return nil
	}
	leaf, err := load(Pair{Chain: f.crt, Key: f.key})
	if err != nil {
		if !e.wrote(s, f) {
			e.unreadable(&s, f)
			return e.saveState(s)
		}
		return e.repair(s)
	}
	if len(f.csr) == 0 {
		if f.csr, err = csrFor(Pair{Chain: f.crt, Key: f.key}); err == nil {
			err = writeFile(filepath.Join(e.SSL, liveCsr), f.csr)
		}
		if err != nil {
			return err
		}
	}
	// Without the kept copy nothing says that a certificate we did not put in is ours.
	p, cur, ok := e.readKept("current.pem")
	if byUs := slices.Contains(s.Ours, Fingerprint(leaf)); ours(s.Mode) && (ok && Fingerprint(cur) != Fingerprint(leaf) || !ok && !byUs) {
		// Also what MOS's script signed over our request while the check was at
		// work: MOS's root, but not a certificate that was chosen here.
		byMOS := e.signedByMOS(leaf) && !byUs
		if ok && (byMOS || byUs) {
			// What MOS's script signed over our request is not kept as MOS's own.
			if e.isMOS(leaf) {
				if err := e.keep("mos.pem", Pair{Chain: f.crt, Key: f.key}); err != nil {
					return err
				}
			}
			what := "A change that was cut off was finished: the certificate you chose last is in use."
			if byMOS {
				what = "MOS made new certificates (ex. Recreate certificates was pressed). Yours was put back; to go back to MOS's own, use the Certificates page."
			}
			// Noted first: it is said, and done with, only once nginx is seen serving it.
			s.Unproven = what
			if err := e.saveState(s); err != nil {
				return err
			}
			next := files{p.Chain, p.Key, f.csr}
			if err := e.writeLive(next); err != nil {
				return e.failed(s, "Your certificate could not be put back: "+err.Error(), err)
			}
			f, leaf = next, cur
		} else {
			s.Mode = ModeOther
			e.once(&s, "other", "Something else put another certificate into MOS's files. The Certificates plugin leaves it there and does not renew or replace it.")
			return e.saveState(s)
		}
	}
	// From here on a step that fails is kept and given back at the end: the ones
	// after it, and the warning before the end, do not depend on it.
	var broken error
	// The files are right but nginx shows something else, ex. a reload that was cut
	// off or reached no process; or a put back that is not proven yet.
	if addr, on := e.HTTPS(); on && ours(s.Mode) {
		c, err := e.Served(addr)
		if s.Unproven != "" || err == nil && chainPrint(c) != chainOf(f.crt) {
			if err := e.apply(f); err != nil {
				what := "The web page does not show the stored certificate: "
				if s.Unproven != "" {
					what = "Your certificate could not be put back yet, it is tried again every minute: "
				}
				e.once(&s, "failed", what+err.Error())
				broken = err
			}
		}
	}
	if s.Unproven != "" && broken == nil { // with HTTPS off there is nothing to see
		e.notify(s.Unproven, "normal")
		s.Unproven = ""
		s.Noticed = slices.DeleteFunc(s.Noticed, func(k string) bool { return k == "failed" })
	}
	switch s.Mode {
	case ModeFolder:
		if d := e.Now().Sub(s.FolderChecked); d >= time.Hour || d < -time.Hour {
			e.refreshFolder(&s)
		}
	case ModeFetch:
		e.refreshFetch(&s)
	case ModeLocal:
		// Read back below, so what was done above has to be on the stick first.
		if err := e.saveState(s); err != nil {
			return err
		}
		if err := e.refreshLocal(leaf); err != nil {
			e.once(&s, "failed", "This server's certificate could not be made again: "+err.Error())
			broken = errors.Join(broken, err)
		} else {
			s = e.state()
		}
	}
	if err := e.saveState(s); err != nil {
		return errors.Join(broken, err)
	}
	return errors.Join(broken, e.expiry())
}

// unreadable says once that files which are not the plugin's do not load.
func (e *Env) unreadable(s *State, f files) {
	sum := sha256.Sum256(slices.Concat(f.crt, f.key))
	e.once(s, fmt.Sprintf("unread %x", sum[:8]), "The certificate and key in MOS's files cannot be read by the Certificates plugin: they do not belong together, "+
		"or are of a kind it does not support (ex. a brainpool curve). The plugin did not write them and leaves them as they are. "+
		"If the web page does not open, put a matching pair there, or press Recreate certificates in MOS.")
	s.Noticed = s.Noticed[max(0, len(s.Noticed)-32):]
}

func (e *Env) failed(s State, message string, err error) error {
	e.once(&s, "failed", message)
	return errors.Join(err, e.saveState(s))
}

// repair: the files MOS starts nginx with do not load, ex. a write was cut off.
func (e *Env) repair(s State) error {
	order := []string{"mos.pem", "previous.pem"}
	if ours(s.Mode) {
		order = []string{"current.pem", "previous.pem", "mos.pem"}
	}
	const what = "MOS's certificate files were missing or did not belong together (ex. a write was cut off), so nginx could not start with them. "
	for _, n := range order {
		p, leaf, ok := e.readKept(n)
		if !ok {
			continue
		}
		csr, err := csrFor(p)
		if err != nil {
			return err
		}
		next := files{p.Chain, p.Key, csr}
		if err := errors.Join(e.writeLive(next), e.apply(next)); err != nil {
			return e.failed(s, what+"Putting a kept copy back failed: "+err.Error(), err)
		}
		e.notify(what+"A kept certificate was put back: "+certName(leaf)+".", "alert")
		if e.isMOS(leaf) {
			s.Mode = ModeMOS
		}
		return e.saveState(s)
	}
	for _, n := range []string{liveCrt, liveKey, liveCsr} {
		if err := removeIfThere(filepath.Join(e.SSL, n)); err != nil {
			return err
		}
	}
	if err := e.regenerate(); err != nil {
		return err
	}
	e.notify(what+"MOS made new ones.", "alert")
	s.Mode = ModeMOS
	return e.saveState(s)
}

// expiry warns at the chosen number of days, at 7, at 1 and after the end.
func (e *Env) expiry() error {
	f := e.readLive()
	leaf, err := leafOf(f.crt)
	if err != nil {
		return err
	}
	cfg, err := e.ReadSettings()
	if err != nil {
		return err
	}
	left := leaf.NotAfter.Sub(e.Now())
	level := -1
	for _, l := range []int{cfg.WarnDays, 7, 1, 0} {
		if left <= time.Duration(l)*24*time.Hour {
			level = l
		}
	}
	if level < 0 {
		return nil
	}
	s := e.state()
	msg := fmt.Sprintf("The certificate of the web page (%s) ends on %s.", certName(leaf), leaf.NotAfter.Format("2 January 2006"))
	if left <= 0 {
		msg = fmt.Sprintf("The certificate of the web page (%s) has ended. Browsers warn now.", certName(leaf))
	}
	// Not held like the others: an untold warning is worked out again, with that day's words.
	if key := fmt.Sprintf("ends %s %d", Fingerprint(leaf)[:11], level); !slices.Contains(s.Noticed, key) && e.Notify("Certificates", msg, "alert") == nil {
		s.Noticed = append(s.Noticed, key)
	}
	return e.saveState(s)
}

// sweep removes what holds a private key and is no longer needed: files a cut
// write left beside the real ones, and uploads that were never used.
func (e *Env) sweep() {
	for _, p := range []string{filepath.Join(e.SSL, liveKey), filepath.Join(e.SSL, liveCrt), filepath.Join(e.SSL, liveCsr),
		e.kept("current.pem"), e.kept("previous.pem"), e.kept("mos.pem"), e.kept("state.json"), e.kept("pending.json"), e.kept(fetchFile)} {
		_ = os.Remove(p + ".new")
	}
	d := filepath.Join(e.RunDir, "inbox")
	list, err := os.ReadDir(d)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	for _, f := range list {
		if i, err := f.Info(); err == nil && e.Now().Sub(i.ModTime()) > 10*time.Minute {
			_ = os.Remove(filepath.Join(d, f.Name()))
		}
	}
}
