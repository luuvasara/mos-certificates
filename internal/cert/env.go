package cert

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Env is where the program looks and what it can do; tests point it elsewhere.
type Env struct {
	SSL        string // MOS's certificate folder on the stick
	Live       string // nginx's copy, in memory
	NginxConf  string
	RunDir     string // memory: the lock and the folder uploads land in
	Settings   string
	SystemJSON string
	IfInet6    string

	Now       func() time.Time
	Run       func(name string, args ...string) (string, error)
	Running   func() bool
	Busy      func() bool                                    // MOS's own nginx script is at work; nil: never
	HupStray  func() (bool, error)                           // reload an nginx the pid file does not know; false: there is none
	Served    func(addr string) ([]*x509.Certificate, error) // the whole chain sent, the server's own first
	Notify    func(title, message, priority string) error
	Addresses func() ([]Address, error)
	Roots     *x509.CertPool
	Wait      time.Duration // how long a reload may take to show
}

// The kinds of certificate in MOS's files.
const (
	ModeMOS    = ""       // MOS's own, not ours to change
	ModeOwn    = "own"    // uploaded or pasted
	ModeFolder = "folder" // taken from a folder, looked at again
	ModeLocal  = "local"  // made here, signed by MOS's root
	ModeFetch  = "fetch"  // fetched from a certificate manager
	ModeOther  = "other"  // put there by someone else: left alone
)

func ours(mode string) bool {
	return mode == ModeOwn || mode == ModeFolder || mode == ModeLocal || mode == ModeFetch
}

// State is what has to be remembered over a restart. Written only when it changes:
// it is on a USB stick.
type State struct {
	Mode          string    `json:"mode"`
	Ours          []string  `json:"ours,omitempty"` // fingerprints this plugin put in
	Noticed       []string  `json:"noticed,omitempty"`
	FolderChecked time.Time `json:"folder_checked,omitzero"`
	FolderProblem string    `json:"folder_problem,omitempty"`
	// The folder that "Use" took from: the settings hold what was last looked at.
	From         folderSource `json:"folder_in_use,omitzero"`
	Unproven     string       `json:"unproven,omitempty"` // put back, not yet seen served: what to say then
	FetchTried   time.Time    `json:"fetch_tried,omitzero"`
	FetchOK      time.Time    `json:"fetch_ok,omitzero"`
	FetchFails   int          `json:"fetch_fails,omitempty"` // tries in a row
	FetchProblem string       `json:"fetch_problem,omitempty"`
	// The record was damaged: what was chosen is not known until it is chosen again.
	Lost bool `json:"lost,omitempty"`
}

const lostRecord = "The plugin's record of the certificate in use (plugin-certificates/state.json on the boot stick) was damaged. " +
	"The certificate and key in MOS's files were not touched. The plugin no longer renews them or puts them back: choose the certificate again on the Certificates page."

// step marks a place where a test build can stop the program, as a cut power or
// a pulled stick would.
var step = func(string) {}

func (e *Env) dir() string          { return filepath.Join(e.SSL, "plugin-certificates") }
func (e *Env) kept(n string) string { return filepath.Join(e.dir(), n) }

func (e *Env) state() State {
	var s State
	b, err := os.ReadFile(e.kept("state.json"))
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	if err == nil && !ours(s.Mode) && s.Mode != ModeMOS && s.Mode != ModeOther {
		err = errors.New("no such mode")
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return State{Mode: ModeOther, Lost: true} // unreadable: change nothing that works
	}
	return s
}

func (e *Env) saveState(s State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	old, err := os.ReadFile(e.kept("state.json"))
	if err == nil && string(old) == string(b) || errors.Is(err, fs.ErrNotExist) && string(b) == `{"mode":""}` {
		return nil // nothing to remember, or nothing new
	}
	if err := os.MkdirAll(e.dir(), 0o700); err != nil {
		return err
	}
	return writeFile(e.kept("state.json"), b)
}

// writeNew writes path.new and forces it to the disk.
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path+".new", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		_ = os.Remove(path + ".new")
	}
	return err
}

func writeFile(path string, b []byte) error {
	if err := writeNew(path, b); err != nil {
		return err
	}
	if err := os.Rename(path+".new", path); err != nil {
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}

// Not every file system can sync a folder; the file itself is synced already.
func syncDir(d string) {
	if f, err := os.Open(d); err == nil {
		_ = f.Sync()
		_ = f.Close()
	}
}

// readLimited reads a regular file of at most 256 KiB.
func readLimited(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, 256<<10+1))
	if err == nil && len(b) > 256<<10 {
		err = fmt.Errorf("%s is larger than 256 KiB: not a certificate", path)
	}
	return b, err
}

// Lock keeps the page's calls and cron's check apart. wait false: ErrBusy.
func (e *Env) Lock(wait bool) (func(), error) {
	if err := os.MkdirAll(e.RunDir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(e.RunDir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	how := syscall.LOCK_EX
	if !wait {
		how |= syscall.LOCK_NB
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			err = ErrBusy
		}
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

// ErrBusy: another run of the program is changing things.
var ErrBusy = errors.New("another change is being made; try again in a moment")

// leafOf is the first certificate of a PEM chain.
func leafOf(chain []byte) (*x509.Certificate, error) {
	b, _ := pem.Decode(chain)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, errors.New("no certificate")
	}
	return x509.ParseCertificate(b.Bytes)
}

// chainPrint tells two chains apart: the same certificate with another chain is another answer.
func chainPrint(certs []*x509.Certificate) string {
	var all []string
	for _, c := range certs {
		all = append(all, Fingerprint(c))
	}
	return strings.Join(all, " ")
}

// chainOf is chainPrint of the certificates in a PEM file.
func chainOf(chain []byte) string {
	var certs []*x509.Certificate
	for b, rest := pem.Decode(chain); b != nil; b, rest = pem.Decode(rest) {
		if c, err := x509.ParseCertificate(b.Bytes); err == nil && b.Type == "CERTIFICATE" {
			certs = append(certs, c)
		}
	}
	return chainPrint(certs)
}

// load checks that a chain and key belong together and gives the server's certificate.
func load(p Pair) (*x509.Certificate, error) {
	if _, err := tls.X509KeyPair(p.Chain, p.Key); err != nil {
		return nil, errors.New("certificate and key do not load together")
	}
	return leafOf(p.Chain)
}

// HTTPS says whether nginx serves it at all, and where to reach it.
func (e *Env) HTTPS() (string, bool) {
	b, err := os.ReadFile(e.NginxConf)
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(strings.TrimSuffix(strings.TrimSpace(line), ";"))
		if len(f) < 3 || f[0] != "listen" || f[2] != "ssl" {
			continue
		}
		a := f[1]
		if _, err := net.LookupPort("tcp", a); err == nil {
			return net.JoinHostPort("127.0.0.1", a), true
		}
		host, port, err := net.SplitHostPort(a)
		if err != nil {
			continue
		}
		switch host {
		case "::":
			host = "::1"
		case "0.0.0.0", "*", "":
			host = "127.0.0.1"
		}
		return net.JoinHostPort(host, port), true
	}
	return "", false
}

// Dial fetches the chain the web page is served with. It only reads it, so it
// does not verify it.
func Dial(addr string) ([]*x509.Certificate, error) {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	certs := c.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("no certificate was sent")
	}
	return certs, nil
}

// StopAt is for test builds: stop is called when the program reaches the step.
func StopAt(name string, stop func()) {
	step = func(n string) {
		if n == name {
			stop()
		}
	}
}

// pemOnlyCertificates keeps the certificate blocks and drops anything else.
func pemOnlyCertificates(b []byte) ([]byte, int) {
	var out []byte
	n := 0
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			return out, n
		}
		if block.Type == "CERTIFICATE" {
			out, n = append(out, pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes})...), n+1
		}
	}
}
