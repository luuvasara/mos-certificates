package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"certificates/internal/cert"
)

func env(t *testing.T) *cert.Env {
	d := t.TempDir()
	return &cert.Env{SSL: filepath.Join(d, "ssl"), Live: filepath.Join(d, "etc"), NginxConf: filepath.Join(d, "nginx.conf"),
		RunDir: filepath.Join(d, "run"), Settings: filepath.Join(d, "settings.json"), SystemJSON: filepath.Join(d, "system.json"),
		Now: time.Now, Running: func() bool { return false },
		Run:       func(string, ...string) (string, error) { return "", errors.New("not in this test") },
		Served:    func(string) ([]*x509.Certificate, error) { return nil, errors.New("not in this test") },
		Notify:    func(string, string, string) error { return nil },
		Addresses: func() ([]cert.Address, error) { return nil, nil },
	}
}

func pair(t *testing.T) (crt, key []byte) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"nas.example.org"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour * 24 * 90)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
}

func TestNoAnswerHoldsTheKey(t *testing.T) {
	e := env(t)
	var out bytes.Buffer
	do := func(args ...string) string {
		out.Reset()
		if err := run(e, args, &out); err != nil {
			t.Fatal(args, err)
		}
		return out.String()
	}
	do("inbox")
	crt, key := pair(t)
	secret := strings.Split(string(key), "\n")[1][:24]
	for name, b := range map[string][]byte{"upload-1": crt, "upload-2": key} {
		if err := os.WriteFile(filepath.Join(e.RunDir, "inbox", name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	answers := do("check-upload", "nas.example.org")
	if !strings.Contains(answers, `"ok":true`) {
		t.Fatal(answers)
	}
	answers += do("use-upload", "nas.example.org") + do("status", "nas.example.org")
	if !strings.Contains(answers, `"mode":"own"`) {
		t.Fatal("control: it was not installed:", answers)
	}
	if strings.Contains(answers, secret) || strings.Contains(answers, "PRIVATE KEY") {
		t.Error("an answer holds the key")
	}
	if _, err := os.Stat(filepath.Join(e.RunDir, "inbox")); err == nil {
		t.Error("the uploaded files are still there")
	}
	for _, f := range []string{"nginx.key", "plugin-certificates/current.pem"} {
		st, err := os.Stat(filepath.Join(e.SSL, f))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Error(f, st, err)
		}
	}
}

func TestOtherNameNeedsAnyway(t *testing.T) {
	e := env(t)
	var out bytes.Buffer
	if err := run(e, []string{"inbox"}, &out); err != nil {
		t.Fatal(err)
	}
	crt, key := pair(t)
	if err := os.WriteFile(filepath.Join(e.RunDir, "inbox", "upload-1"), append(crt, key...), 0o600); err != nil {
		t.Fatal(err)
	}
	installed := func() bool {
		_, err := os.Stat(filepath.Join(e.SSL, "nginx.crt"))
		return err == nil
	}
	if err := run(e, []string{"use-upload", "other.example.org"}, &out); err != nil || installed() {
		t.Fatal("installed without being confirmed", err)
	}
	if err := run(e, []string{"use-upload", "other.example.org", "anyway"}, &out); err != nil || !installed() {
		t.Fatal("not installed when confirmed", err, out.String())
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"nonsense"}, {"use-upload", "x", "please"}, {"status", "a", "anyway", "b"}} {
		if err := run(env(t), args, &bytes.Buffer{}); !errors.Is(err, usage) {
			t.Error(args, err)
		}
	}
}
