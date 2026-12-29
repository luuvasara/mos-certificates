package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Address is one address of one network interface.
type Address struct{ Interface, IP string }

// Name is a name or address for this server's own certificate, and why it is in.
type Name struct {
	Value string `json:"value"`
	Why   string `json:"why"`
}

// Interfaces of containers and virtual machines: nobody opens the page by them.
var internal = []string{"docker", "veth", "br-", "virbr", "lxcbr", "vnet", "tap", "cni", "flannel", "cali", "kube"}

var dnsName = regexp.MustCompile(`^(\*\.)?[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$`)

// SystemAddresses asks the kernel. Temporary and deprecated IPv6 addresses are
// left out: they change every day.
func (e *Env) SystemAddresses() ([]Address, error) {
	passing := map[string]bool{}
	if b, err := os.ReadFile(e.IfInet6); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 6 || len(f[0]) != 32 {
				continue
			}
			flags, err := strconv.ParseUint(f[4], 16, 32)
			// temporary 0x01, deprecated 0x20, tentative 0x40
			if err != nil || flags&0x61 == 0 {
				continue
			}
			var ip [16]byte
			for i := range ip {
				v, _ := strconv.ParseUint(f[0][2*i:2*i+2], 16, 8)
				ip[i] = byte(v)
			}
			passing[net.IP(ip[:]).String()] = true
		}
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []Address
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !passing[n.IP.String()] {
				out = append(out, Address{i.Name, n.IP.String()})
			}
		}
	}
	return out, nil
}

// Wanted lists every name and address this server is reached by, as far as it
// can tell, and the ones the administrator added.
func (e *Env) Wanted(extra string) ([]Name, error) {
	var out []Name
	seen := map[string]bool{}
	add := func(v, why string) {
		if k := strings.ToLower(v); v != "" && !seen[k] {
			seen[k] = true
			out = append(out, Name{v, why})
		}
	}
	if h, search := e.Configured(); h != "" {
		add(h+"."+search, "host name and DNS search name in MOS")
		add(h, "host name alone")
		add(h+".local", "found by mDNS")
	}
	add("localhost", "on the server itself")
	add("127.0.0.1", "on the server itself")
	add("::1", "on the server itself")
	addrs, err := e.Addresses()
	if err != nil {
		return nil, fmt.Errorf("the network addresses cannot be read: %w", err)
	}
	for _, a := range addrs {
		ip := net.ParseIP(a.IP)
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() ||
			slices.ContainsFunc(internal, func(p string) bool { return strings.HasPrefix(a.Interface, p) }) {
			continue
		}
		add(ip.String(), "address of "+a.Interface)
	}
	for _, v := range strings.FieldsFunc(extra, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		if ip := net.ParseIP(v); ip != nil {
			add(ip.String(), "added by you")
		} else if len(v) <= 253 && dnsName.MatchString(v) {
			add(v, "added by you")
		} else {
			return nil, fmt.Errorf("%q is not a host name or address (ex. nas.example.org or 192.168.1.10)", v)
		}
	}
	return out, nil
}

// makeLocal signs a certificate for the names with the root MOS made, so that a
// device that trusts that root once trusts this one and the next.
func (e *Env) makeLocal(list []Name) (Pair, error) {
	crt, err := os.ReadFile(filepath.Join(e.SSL, "root", "ca.crt"))
	if err != nil {
		return Pair{}, errors.New("MOS's root certificate is missing: use Recreate certificates on MOS's System page first")
	}
	key, err := os.ReadFile(filepath.Join(e.SSL, "root", "ca.key"))
	if err != nil {
		return Pair{}, errors.New("MOS's root key is missing: use Recreate certificates on MOS's System page first")
	}
	ca, err := tls.X509KeyPair(crt, key)
	if err != nil {
		return Pair{}, errors.New("MOS's root certificate and key do not load together")
	}
	root, err := x509.ParseCertificate(ca.Certificate[0])
	if err != nil {
		return Pair{}, err
	}
	now := e.Now()
	if !now.Before(root.NotAfter) || !root.IsCA {
		return Pair{}, errors.New("MOS's root certificate has ended or cannot sign")
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Pair{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return Pair{}, err
	}
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: list[0].Value, Organization: []string{"MOS"}},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(397 * 24 * time.Hour), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if t.NotAfter.After(root.NotAfter) {
		t.NotAfter = root.NotAfter
	}
	for _, n := range list {
		if ip := net.ParseIP(n.Value); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
		} else {
			t.DNSNames = append(t.DNSNames, n.Value)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, root, &leafKey.PublicKey, ca.PrivateKey)
	if err != nil {
		return Pair{}, err
	}
	k, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return Pair{}, err
	}
	return Pair{Chain: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})}, nil
}

// UseLocal makes and installs this server's own certificate.
func (e *Env) UseLocal(inUse string, confirmed bool) (Report, error) {
	s, err := e.ReadSettings()
	if err != nil {
		return Report{}, err
	}
	list, err := e.Wanted(s.ExtraNames)
	if err != nil {
		return Report{}, err
	}
	p, err := e.makeLocal(list)
	if err != nil {
		return Report{}, err
	}
	o := e.options(inUse)
	if root, err := e.rootCA(); err == nil {
		o.Roots = x509.NewCertPool()
		o.Roots.AddCert(root)
	}
	r, p := Check([][]byte{p.Chain, p.Key}, o)
	if !r.OK || r.NeedsConfirm && !confirmed {
		return r, nil
	}
	return r, e.Install(p, ModeLocal)
}

// Missing says which wanted names the certificate does not cover.
func Missing(c *x509.Certificate, list []Name) []string {
	out := []string{}
	for _, n := range list {
		if c.VerifyHostname(n.Value) != nil && !slices.Contains(c.DNSNames, n.Value) {
			out = append(out, n.Value)
		}
	}
	return out
}

// refreshLocal makes the certificate again when it ends within 30 days, when
// this server got a new address or name, or when MOS's root changed.
func (e *Env) refreshLocal(leaf *x509.Certificate) error {
	s, err := e.ReadSettings()
	if err != nil {
		return err
	}
	list, err := e.Wanted(s.ExtraNames)
	if err != nil {
		return err
	}
	root, err := e.rootCA()
	if err != nil {
		return err
	}
	why := ""
	switch missing := Missing(leaf, list); {
	case len(missing) > 0:
		why = "this server is now also reached by " + strings.Join(missing, ", ")
	case leaf.NotAfter.Sub(e.Now()) < 30*24*time.Hour && root.NotAfter.After(leaf.NotAfter):
		why = "the old one was about to end"
	case leaf.CheckSignatureFrom(root) != nil:
		why = "MOS has a new root certificate, which your devices have to trust again"
	default:
		return nil
	}
	p, err := e.makeLocal(list)
	if err != nil {
		return err
	}
	if err := e.Install(p, ModeLocal); err != nil {
		return err
	}
	e.notify("This server's certificate was made again: "+why+".", "normal")
	return nil
}
