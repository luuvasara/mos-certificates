package cert

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Configured is the name MOS is set up with, ex. nas.example.org.
func (e *Env) Configured() (host, search string) {
	var s struct {
		Hostname string `json:"hostname"`
		WebUI    struct {
			Search string `json:"local_dns_searchname"`
		} `json:"webui"`
	}
	b, err := os.ReadFile(e.SystemJSON)
	if err != nil || json.Unmarshal(b, &s) != nil {
		return "", ""
	}
	if s.WebUI.Search == "" {
		s.WebUI.Search = "local"
	}
	return s.Hostname, s.WebUI.Search
}

// options: the address the page is open by has to be covered; MOS's configured
// name only warns.
func (e *Env) options(inUse string) CheckOptions {
	o := CheckOptions{Now: e.Now(), Roots: e.roots()}
	if inUse != "" {
		o.Hosts = append(o.Hosts, Host{inUse, "this page is open by it"})
	}
	if h, search := e.Configured(); h != "" && !strings.EqualFold(h+"."+search, inUse) {
		name := h + "." + search
		if inUse == "" {
			o.Hosts = append(o.Hosts, Host{name, "the name MOS is set up with"})
		} else {
			o.Hosts = append(o.Hosts, Host{name, "the name MOS is set up with; fine if you do not use it"})
		}
	}
	return o
}

const maxUploads = 8

// Inbox is where the page's uploads land: memory, root only. It is emptied first.
func (e *Env) Inbox() (string, error) {
	d := filepath.Join(e.RunDir, "inbox")
	if err := os.RemoveAll(d); err != nil {
		return "", err
	}
	return d, os.MkdirAll(d, 0o700)
}

// Discard forgets what was uploaded.
func (e *Env) Discard() error { return os.RemoveAll(filepath.Join(e.RunDir, "inbox")) }

func (e *Env) uploaded() ([][]byte, error) {
	d := filepath.Join(e.RunDir, "inbox")
	list, err := os.ReadDir(d)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(list) > maxUploads {
		return nil, fmt.Errorf("more than %d files", maxUploads)
	}
	var out [][]byte
	for _, f := range list {
		b, err := readLimited(filepath.Join(d, f.Name()))
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// CheckUpload looks at the uploaded files and changes nothing.
func (e *Env) CheckUpload(inUse string) (Report, error) {
	in, err := e.uploaded()
	if err != nil {
		return Report{}, err
	}
	r, _ := Check(in, e.options(inUse))
	return r, nil
}

// UseUpload installs the uploaded pair. confirmed: also when it does not cover
// the address in use. The uploaded files are removed once they are in use.
func (e *Env) UseUpload(inUse string, confirmed bool) (Report, error) {
	in, err := e.uploaded()
	if err != nil {
		return Report{}, err
	}
	r, p := Check(in, e.options(inUse))
	if !r.OK || r.NeedsConfirm && !confirmed {
		return r, nil
	}
	if err := e.Install(p, ModeOwn); err != nil {
		return r, err
	}
	return r, e.Discard()
}

// folderSource is where a certificate is taken from in a folder.
type folderSource struct {
	Folder   string `json:"folder"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

// chosenFolder is what the page saved.
func (e *Env) chosenFolder() (folderSource, error) {
	s, err := e.ReadSettings()
	if err != nil {
		return folderSource{}, fmt.Errorf("the settings cannot be read: %w", err)
	}
	return folderSource{s.Folder, s.CertFile, s.KeyFile}, nil
}

func folderFiles(s folderSource) ([][]byte, error) {
	if !filepath.IsAbs(s.Folder) {
		return nil, errors.New("no folder is set: give the full path, ex. /mnt/POOL/appdata/certificates")
	}
	var out [][]byte
	for i, n := range []string{s.CertFile, s.KeyFile} {
		if n != filepath.Base(n) || n == ".." {
			return nil, fmt.Errorf("%q is not a file name", n)
		}
		if i == 1 && n == s.CertFile {
			break // one file with both
		}
		b, err := readLimited(filepath.Join(s.Folder, n))
		if err != nil {
			return nil, fmt.Errorf("cannot read from the folder: %w", err)
		}
		out = append(out, b)
	}
	return out, nil
}

// CheckFolder looks at the folder's files and changes nothing.
func (e *Env) CheckFolder(inUse string) (Report, error) {
	from, err := e.chosenFolder()
	if err != nil {
		return Report{}, err
	}
	in, err := folderFiles(from)
	if err != nil {
		return Report{}, err
	}
	r, _ := Check(in, e.options(inUse))
	return r, nil
}

// UseFolder installs from the folder and keeps looking at it.
func (e *Env) UseFolder(inUse string, confirmed bool) (Report, error) {
	from, err := e.chosenFolder()
	if err != nil {
		return Report{}, err
	}
	in, err := folderFiles(from)
	if err != nil {
		return Report{}, err
	}
	r, p := Check(in, e.options(inUse))
	if !r.OK || r.NeedsConfirm && !confirmed {
		return r, nil
	}
	if err := e.Install(p, ModeFolder); err != nil {
		return r, err
	}
	s := e.state()
	s.From, s.FolderChecked, s.FolderProblem = from, e.Now(), ""
	return r, e.saveState(s)
}

// refreshFolder takes a renewed certificate from the folder. One that is faulty,
// or that lost a name the present one has, is not taken.
func (e *Env) refreshFolder(s *State) {
	s.FolderChecked = e.Now()
	problem := func(text string) {
		if s.FolderProblem != text {
			e.notify("The certificate from your folder was not taken: "+text+". The present one stays in use.", "alert")
		}
		s.FolderProblem = text
	}
	in, err := folderFiles(s.From)
	if err != nil {
		problem(err.Error())
		return
	}
	changed, text := e.takeRenewal(in, ModeFolder)
	if text != "" {
		problem(text)
		return
	}
	if !changed {
		s.FolderProblem = ""
		return
	}
	latest := e.state()
	latest.FolderChecked, latest.FolderProblem = e.Now(), ""
	*s = latest
}
