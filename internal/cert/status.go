package cert

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// Root is MOS's own certificate authority, the public half.
type Root struct {
	Info
	PEM string `json:"pem"`
}

// RootCA gives the certificate a device has to trust. Never the key.
func (e *Env) RootCA() (Root, error) {
	c, err := e.rootCA()
	if err != nil {
		return Root{}, errors.New("MOS has no root certificate")
	}
	b, err := os.ReadFile(filepath.Join(e.SSL, "root", "ca.crt"))
	if err != nil {
		return Root{}, err
	}
	p, _ := pemOnlyCertificates(b)
	return Root{*Describe(c, e.Now()), string(p)}, nil
}

// Preview is what this server's own certificate would hold.
type Preview struct {
	Names []Name `json:"names"`
}

// PreviewLocal changes nothing.
func (e *Env) PreviewLocal() (Preview, error) {
	s, err := e.ReadSettings()
	if err != nil {
		return Preview{}, err
	}
	n, err := e.Wanted(s.ExtraNames)
	return Preview{n}, err
}

// Status is what the page shows. It holds nothing secret.
type Status struct {
	Mode          string       `json:"mode"`
	HTTPS         bool         `json:"https"`
	Served        *Info        `json:"served,omitempty"`
	Source        string       `json:"source"`
	Covered       bool         `json:"covered"` // the name the page is open by
	Missing       []string     `json:"missing"` // this server's names it does not cover
	Root          *Info        `json:"root,omitempty"`
	Settings      Settings     `json:"settings"`
	FolderProblem string       `json:"folder_problem,omitempty"`
	Problems      []string     `json:"problems"`
	Fetch         *FetchStatus `json:"fetch,omitempty"`
}

// Status reads; it changes nothing.
func (e *Env) Status(inUse string) (Status, error) {
	st := e.state()
	s := Status{Mode: st.Mode, FolderProblem: st.FolderProblem, Missing: []string{}, Problems: []string{}}
	if c, err := e.fetchConfig(); err == nil {
		s.Fetch = &FetchStatus{CertURL: c.CertURL, KeyURL: c.KeyURL, CA: c.CA, CertKeyHint: hint(c.CertKey), KeyKeyHint: hint(c.KeyKey), LastOK: st.FetchOK, Problem: st.FetchProblem}
	}
	if st.Lost {
		s.Problems = append(s.Problems, lostRecord)
	}
	cfg, err := e.ReadSettings()
	if err != nil {
		s.Problems = append(s.Problems, "The settings cannot be read: "+err.Error())
	}
	s.Settings = cfg
	if c, err := e.rootCA(); err == nil {
		s.Root = Describe(c, e.Now())
	} else if !errors.Is(err, fs.ErrNotExist) {
		s.Problems = append(s.Problems, "MOS's root certificate cannot be read.")
	}
	stored, serr := leafOf(e.readLive().crt)
	leaf := stored
	addr, on := e.HTTPS()
	s.HTTPS = on
	if on {
		c, err := e.Served(addr)
		if err != nil {
			s.Problems = append(s.Problems, "The web page's certificate could not be fetched from "+addr+": "+err.Error())
		} else {
			leaf, s.Source = c[0], "read from "+addr
			if serr == nil && Fingerprint(c[0]) != Fingerprint(stored) {
				s.Problems = append(s.Problems, "nginx shows another certificate than the one in MOS's files. It is corrected within a minute.")
			}
		}
	}
	if s.Source == "" && serr == nil {
		s.Source = "read from " + filepath.Join(e.SSL, liveCrt)
	}
	if leaf == nil {
		return s, nil
	}
	s.Served = Describe(leaf, e.Now())
	s.Covered = inUse == "" || leaf.VerifyHostname(inUse) == nil
	if list, err := e.Wanted(cfg.ExtraNames); err == nil {
		s.Missing = Missing(leaf, list)
	} else {
		s.Problems = append(s.Problems, err.Error())
	}
	return s, nil
}
