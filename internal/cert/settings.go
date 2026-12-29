package cert

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strings"
)

// Settings are written by the page through MOS's settings call. Nothing secret.
type Settings struct {
	Folder     string `json:"folder"`
	CertFile   string `json:"cert_file"`
	KeyFile    string `json:"key_file"`
	WarnDays   int    `json:"warn_days"`
	ExtraNames string `json:"extra_names"`
}

// ReadSettings fills in what is missing with the defaults.
func (e *Env) ReadSettings() (Settings, error) {
	var s Settings
	b, err := os.ReadFile(e.Settings)
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	s.Folder = strings.TrimSpace(s.Folder)
	if s.CertFile == "" {
		s.CertFile = "fullchain.pem"
	}
	if s.KeyFile == "" {
		s.KeyFile = "privkey.pem"
	}
	if s.WarnDays < 1 || s.WarnDays > 90 {
		s.WarnDays = 21
	}
	return s, err
}
