package cert

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"time"
)

// Host is a name or address the certificate should be valid for, and why.
type Host struct{ Name, Why string }

// CheckOptions: Hosts[0] is the one that has to be covered, or the administrator
// confirms; the others only warn. Roots are the ones the system trusts.
type CheckOptions struct {
	Now   time.Time
	Hosts []Host
	Roots *x509.CertPool
}

// Info describes a certificate. It holds nothing secret.
type Info struct {
	Names       []string  `json:"names"`
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	DaysLeft    int       `json:"days_left"`
	Fingerprint string    `json:"fingerprint"`
	KeyType     string    `json:"key_type"`
}

// Report is what was found, in words for the page.
type Report struct {
	OK           bool     `json:"ok"`
	NeedsConfirm bool     `json:"needs_confirm"`
	Errors       []string `json:"errors"`
	Warnings     []string `json:"warnings"`
	Notes        []string `json:"notes"`
	Leaf         *Info    `json:"leaf,omitempty"`
	Chain        []string `json:"chain"`
	Incomplete   bool     `json:"-"` // the chain reaches no root given here or known here
}

func (r *Report) fail(f string, a ...any) { r.Errors = append(r.Errors, fmt.Sprintf(f, a...)) }
func (r *Report) warn(f string, a ...any) { r.Warnings = append(r.Warnings, fmt.Sprintf(f, a...)) }
func (r *Report) note(f string, a ...any) { r.Notes = append(r.Notes, fmt.Sprintf(f, a...)) }

// Fingerprint is the SHA-256 of the certificate as browsers show it.
func Fingerprint(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	h := strings.ToUpper(hex.EncodeToString(s[:]))
	var b []string
	for i := 0; i < len(h); i += 2 {
		b = append(b, h[i:i+2])
	}
	return strings.Join(b, ":")
}

func keyType(pub any) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	}
	return strings.TrimPrefix(fmt.Sprintf("%T", pub), "*")
}

// Describe says what a certificate is.
func Describe(c *x509.Certificate, now time.Time) *Info {
	names := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	days := int(c.NotAfter.Sub(now) / (24 * time.Hour))
	if now.After(c.NotAfter) {
		days = -1
	}
	return &Info{Names: names, Subject: c.Subject.String(), Issuer: c.Issuer.String(), NotBefore: c.NotBefore,
		NotAfter: c.NotAfter, DaysLeft: days, Fingerprint: Fingerprint(c), KeyType: keyType(c.PublicKey)}
}

func certName(c *x509.Certificate) string {
	if c.Subject.CommonName != "" {
		return c.Subject.CommonName
	}
	if len(c.DNSNames) > 0 {
		return c.DNSNames[0]
	}
	return c.Subject.String()
}

const convert = "A .pfx or .p12 file is converted with: openssl pkcs12 -in my.pfx -out all.pem -noenc . " +
	"A binary .cer or .der with: openssl x509 -inform der -in my.cer -out my.pem ."

const decrypt = "Make a copy without a passphrase on your own computer with: openssl pkey -in key.pem -out key-plain.pem " +
	"(it asks for the passphrase). The server has to read the key at every start with nobody there to type it."

type parsed struct {
	certs []*x509.Certificate
	keys  []crypto.Signer
	keyPE [][]byte
}

// parse reads every PEM block of every file. Its messages never quote the input.
func parse(files [][]byte, r *Report) (p parsed) {
	for i, f := range files {
		found := false
		for rest := f; ; {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			found = true
			switch {
			case b.Type == "CERTIFICATE":
				c, err := x509.ParseCertificate(b.Bytes)
				if err != nil {
					r.fail("Input %d holds a certificate that cannot be read: %v.", i+1, err)
					continue
				}
				dup := false
				for _, o := range p.certs {
					dup = dup || bytes.Equal(o.Raw, c.Raw)
				}
				if !dup {
					p.certs = append(p.certs, c)
				}
			case b.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(b.Headers["Proc-Type"], "ENCRYPTED"):
				r.fail("The private key is protected with a passphrase. " + decrypt)
			case strings.HasSuffix(b.Type, "PRIVATE KEY"):
				k := parseKey(b.Bytes)
				if k == nil {
					r.fail("Input %d holds a private key of a kind that cannot be used. RSA or ECDSA, please.", i+1)
					continue
				}
				dup := false
				for _, o := range p.keys {
					dup = dup || samePublic(o.Public(), k.Public())
				}
				if !dup {
					p.keys = append(p.keys, k)
					p.keyPE = append(p.keyPE, pem.EncodeToMemory(&pem.Block{Type: b.Type, Bytes: b.Bytes}))
				}
			}
		}
		if !found {
			r.fail("Input %d is not a PEM file (text that starts with -----BEGIN). %s", i+1, convert)
		}
	}
	return p
}

func parseKey(der []byte) crypto.Signer {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		s, _ := k.(crypto.Signer)
		return s
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k
	}
	return nil
}

func samePublic(a, b crypto.PublicKey) bool {
	e, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && e.Equal(b)
}

func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

// order follows the signatures from the server's certificate upwards.
func order(leaf *x509.Certificate, all []*x509.Certificate) []*x509.Certificate {
	out := []*x509.Certificate{leaf}
	used := map[*x509.Certificate]bool{leaf: true}
	for cur := leaf; !selfSigned(cur); {
		var next *x509.Certificate
		for _, c := range all {
			if !used[c] && bytes.Equal(c.RawSubject, cur.RawIssuer) && cur.CheckSignatureFrom(c) == nil {
				next = c
				break
			}
		}
		if next == nil {
			break
		}
		out, used[next], cur = append(out, next), true, next
	}
	return out
}

// Check looks at what the administrator gave, before anything is changed. The
// pair is only filled when the report is OK.
func Check(files [][]byte, o CheckOptions) (Report, Pair) {
	r := Report{Errors: []string{}, Warnings: []string{}, Notes: []string{}, Chain: []string{}}
	if len(files) == 0 {
		r.fail("Nothing was given: a certificate and its private key are needed.")
		return r, Pair{}
	}
	p := parse(files, &r)
	if len(r.Errors) > 0 {
		return r, Pair{}
	}
	switch {
	case len(p.certs) == 0:
		r.fail("The certificate is missing (a block that starts with -----BEGIN CERTIFICATE-----).")
	case len(p.keys) == 0:
		r.fail("The private key is missing (a block that starts with -----BEGIN PRIVATE KEY-----, often privkey.pem).")
	case len(p.keys) > 1:
		r.fail("There is more than one private key. Give the one that belongs to the certificate.")
	}
	if len(r.Errors) > 0 {
		return r, Pair{}
	}
	var leaf *x509.Certificate
	for _, c := range p.certs {
		if samePublic(c.PublicKey, p.keys[0].Public()) && (leaf == nil || leaf.IsCA && !c.IsCA) {
			leaf = c
		}
	}
	if leaf == nil {
		var n []string
		for _, c := range p.certs {
			if !c.IsCA {
				n = append(n, certName(c))
			}
		}
		r.fail("The private key does not belong to the certificate (%s). Take both from the same issue; after a renewal both change.", strings.Join(n, ", "))
		return r, Pair{}
	}
	r.Leaf = Describe(leaf, o.Now)
	checkLeaf(leaf, o.Now, &r)

	chain := order(leaf, p.certs)
	for _, c := range chain {
		r.Chain = append(r.Chain, certName(c))
	}
	// The order as given, over the certificates that are used.
	var given []*x509.Certificate
	for _, c := range p.certs {
		for _, u := range chain {
			if c == u {
				given = append(given, c)
			}
		}
	}
	for i := range given {
		if given[i] != chain[i] {
			r.note("The certificates were put in order: the server's own first, then who signed it.")
			break
		}
	}
	if n := len(p.certs) - len(chain); n > 0 {
		r.note("%d certificate(s) that are not part of the chain are left out.", n)
	}
	for _, c := range chain[1:] {
		if o.Now.Before(c.NotBefore) {
			r.fail("The certificate %q in the chain only begins on %s. If that looks wrong, check this server's clock.", certName(c), c.NotBefore.Format("2 January 2006"))
		}
		if o.Now.After(c.NotAfter) {
			r.fail("The certificate %q in the chain ended on %s. Get the current chain from the issuer.", certName(c), c.NotAfter.Format("2 January 2006"))
		}
		if weak(c) && !selfSigned(c) {
			r.fail("The certificate %q in the chain is signed with SHA-1 or MD5, which browsers refuse.", certName(c))
		}
	}

	top := chain[len(chain)-1]
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	// Asked at a time inside the leaf's life: the dates are checked above.
	when := o.Now
	if when.Before(leaf.NotBefore) || when.After(leaf.NotAfter) {
		when = leaf.NotAfter.Add(-time.Minute)
	}
	verify := func(roots *x509.CertPool) error {
		_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: when,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		return err
	}
	roots := o.Roots
	if roots == nil {
		roots = x509.NewCertPool()
	}
	err := verify(roots)
	if err != nil {
		// Unknown here is one thing, wrong in itself another: ask again with the
		// chain's own top as the root. A fault in the chain stays then.
		own := x509.NewCertPool()
		own.AddCert(top)
		if fault := verify(own); fault != nil && len(r.Errors) == 0 {
			r.fail("Browsers would refuse this chain: %s.", strings.TrimPrefix(fault.Error(), "x509: "))
		}
	}
	switch {
	case err == nil:
	case selfSigned(top) && len(chain) == 1:
		r.warn("This certificate is signed by itself. Every browser warns until this very certificate is marked as trusted on it.")
	case selfSigned(top):
		r.note("The chain ends in a private certificate authority, %q: browsers trust it only where that root is installed.", certName(top))
	default:
		// nginx serves it all the same: an authority of one's own is common at home.
		r.NeedsConfirm, r.Incomplete = true, true
		r.warn("The chain is not complete as far as this server can tell: %q was issued by %q, which is neither among the certificates given "+
			"nor known here. With an authority of your own, browsers that have its root are fine. With a public one, a certificate is missing "+
			"(most issuers give one file for this, often called fullchain.pem): many phones and programs will refuse it.",
			certName(top), top.Issuer.CommonName)
	}

	covered(leaf, o.Hosts, &r)
	if len(r.Errors) > 0 {
		return r, Pair{}
	}
	served := chain
	if len(served) > 1 && selfSigned(top) {
		served = served[:len(served)-1] // a client must have the root already
	}
	var out bytes.Buffer
	for _, c := range served {
		_ = pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	r.OK = true
	return r, Pair{Chain: out.Bytes(), Key: p.keyPE[0]}
}

func weak(c *x509.Certificate) bool {
	switch c.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	return false
}

func checkLeaf(c *x509.Certificate, now time.Time, r *Report) {
	const date = "2 January 2006 15:04 MST"
	switch {
	case c.IsCA:
		r.fail("This is the certificate of a certificate authority, not of a server.")
	case now.After(c.NotAfter):
		r.fail("The certificate ended on %s. Renew it first.", c.NotAfter.Format(date))
	case now.Before(c.NotBefore):
		r.fail("The certificate only begins on %s. If that looks wrong, check this server's clock.", c.NotBefore.Format(date))
	case c.NotAfter.Sub(now) < 7*24*time.Hour:
		r.warn("The certificate ends in less than 7 days, on %s.", c.NotAfter.Format(date))
	}
	if len(c.DNSNames)+len(c.IPAddresses) == 0 {
		r.fail("The certificate has no name in it (no subject alternative name). Browsers accept it for no address at all.")
	}
	if weak(c) {
		r.fail("The certificate is signed with SHA-1 or MD5, which browsers refuse.")
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			r.fail("The key is RSA with %d bits. Browsers and nginx refuse less than 2048.", k.N.BitLen())
		}
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			r.fail("The key is on the curve %s, which common browsers do not accept. Use P-256 or P-384.", k.Curve.Params().Name)
		}
	default:
		r.fail("The key is of a kind (%s) that browsers do not accept from a web server. Use RSA or ECDSA.", keyType(c.PublicKey))
	}
	if len(c.ExtKeyUsage) > 0 {
		server := false
		for _, u := range c.ExtKeyUsage {
			server = server || u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny
		}
		if !server {
			r.fail("The certificate is not for a server: its allowed uses do not include TLS server authentication.")
		}
	}
	// https://support.apple.com/103769
	if c.NotAfter.Sub(c.NotBefore) > 825*24*time.Hour {
		r.warn("It is valid for more than 825 days. Apple devices refuse such a server certificate.")
	}
}

func covered(leaf *x509.Certificate, hosts []Host, r *Report) {
	for i, h := range hosts {
		if leaf.VerifyHostname(h.Name) == nil {
			continue
		}
		r.warn("The certificate is not valid for %s (%s). A browser that opens the page by it will warn.", h.Name, h.Why)
		if i == 0 {
			r.NeedsConfirm = true
		}
	}
}
