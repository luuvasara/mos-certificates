package cert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

var now = time.Now()

type made struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func (m made) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.cert.Raw})
}

func (m made) keyPEM(t testing.TB) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(m.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func ecKey(t testing.TB) crypto.Signer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

type opt func(*x509.Certificate)

func names(n ...string) opt {
	return func(c *x509.Certificate) {
		for _, s := range n {
			if ip := net.ParseIP(s); ip != nil {
				c.IPAddresses = append(c.IPAddresses, ip)
			} else {
				c.DNSNames = append(c.DNSNames, s)
			}
		}
	}
}
func valid(from, to time.Duration) opt {
	return func(c *x509.Certificate) { c.NotBefore, c.NotAfter = now.Add(from), now.Add(to) }
}

const day = 24 * time.Hour

var serial int64 = 100

// issue makes a certificate signed by parent, or by itself when parent is nil.
func issue(t testing.TB, cn string, ca bool, parent *made, key crypto.Signer, opts ...opt) made {
	t.Helper()
	if key == nil {
		key = ecKey(t)
	}
	serial++
	c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: now.Add(-day), NotAfter: now.Add(90 * day), BasicConstraintsValid: true, IsCA: ca}
	if ca {
		c.KeyUsage = x509.KeyUsageCertSign
		c.NotAfter = now.Add(3650 * day)
	} else {
		c.KeyUsage = x509.KeyUsageDigitalSignature
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	for _, o := range opts {
		o(c)
	}
	p, pk := c, key
	if parent != nil {
		p, pk = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, c, p, key.Public(), pk)
	if err != nil {
		t.Fatal(err)
	}
	out, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return made{out, key}
}

// chain makes root, intermediate and a leaf for the names.
func chain(t testing.TB, n ...string) (root, mid, leaf made) {
	root = issue(t, "Test Root", true, nil, nil)
	mid = issue(t, "Test Intermediate", true, &root, nil)
	leaf = issue(t, n[0], false, &mid, nil, names(n...))
	return
}

func pool(r ...made) *x509.CertPool {
	p := x509.NewCertPool()
	for _, m := range r {
		p.AddCert(m.cert)
	}
	return p
}

func rsaKey(t testing.TB, bits int) crypto.Signer {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func edKey(t testing.TB) crypto.Signer {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func join(b ...[]byte) []byte {
	var out []byte
	for _, x := range b {
		out = append(out, x...)
	}
	return out
}

type x509Cert = x509.Certificate

var clientOnly = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}

func toJSON(t testing.TB, v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type (
	signer = crypto.Signer
	timeT  = time.Time
	timeD  = time.Duration
)

const hour = time.Hour
