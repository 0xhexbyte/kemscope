package probe

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/redteampartners/kemscope/internal/result"
)

// CertInfo summarises the leaf certificate from a handshake. The chain is
// verified against the system roots separately from the handshake (which
// used InsecureSkipVerify).
func CertInfo(st *tls.ConnectionState, name string, now time.Time) *result.Cert {
	if st == nil || len(st.PeerCertificates) == 0 {
		return nil
	}
	leaf := st.PeerCertificates[0]
	c := &result.Cert{
		Subject:     leaf.Subject.CommonName,
		Issuer:      IssuerName(leaf),
		Key:         KeyDesc(leaf),
		Sig:         leaf.SignatureAlgorithm.String(),
		NotAfter:    leaf.NotAfter.UTC(),
		Expired:     now.After(leaf.NotAfter),
		ExpiresSoon: !now.After(leaf.NotAfter) && leaf.NotAfter.Sub(now) < 30*24*time.Hour,
	}
	if c.Subject == "" && len(leaf.DNSNames) > 0 {
		c.Subject = leaf.DNSNames[0]
	}
	inter := x509.NewCertPool()
	for _, ic := range st.PeerCertificates[1:] {
		inter.AddCert(ic)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Intermediates: inter, CurrentTime: now})
	c.ChainValid = err == nil
	if err != nil {
		c.ChainError = err.Error()
	}
	c.NameMatch = leaf.VerifyHostname(name) == nil // handles IP literals too
	return c
}

// IssuerName returns "CN / O" (or whichever is present).
func IssuerName(c *x509.Certificate) string {
	cn := c.Issuer.CommonName
	o := ""
	if len(c.Issuer.Organization) > 0 {
		o = c.Issuer.Organization[0]
	}
	switch {
	case cn != "" && o != "" && cn != o:
		return cn + " / " + o
	case cn != "":
		return cn
	}
	return o
}

// KeyDesc describes the leaf public key, e.g. RSA-2048 or ECDSA-P-256.
func KeyDesc(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA-" + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}
