package tlsrec

import "fmt"

// Group code points (IANA TLS Supported Groups).
const (
	GroupX25519             = 29
	GroupP256               = 23
	GroupP384               = 24
	GroupP521               = 25
	GroupX25519MLKEM768     = 4588
	GroupSecP256r1MLKEM768  = 4587
	GroupSecP384r1MLKEM1024 = 4589
)

var groupNames = map[uint16]string{
	GroupX25519:             "X25519",
	GroupP256:               "P-256",
	GroupP384:               "P-384",
	GroupP521:               "P-521",
	30:                      "X448",
	256:                     "ffdhe2048",
	257:                     "ffdhe3072",
	GroupX25519MLKEM768:     "X25519MLKEM768",
	GroupSecP256r1MLKEM768:  "SecP256r1MLKEM768",
	GroupSecP384r1MLKEM1024: "SecP384r1MLKEM1024",
	0x6399:                  "X25519Kyber768Draft00",
}

// GroupName returns a display name for a TLS group code point.
func GroupName(id uint16) string {
	if n, ok := groupNames[id]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", id)
}

// IsPQGroup reports whether id is a hybrid post-quantum group kemscope counts as
// PQ-ready.
func IsPQGroup(id uint16) bool {
	switch id {
	case GroupX25519MLKEM768, GroupSecP256r1MLKEM768, GroupSecP384r1MLKEM1024:
		return true
	}
	return false
}

// IsPQGroupName is IsPQGroup by display name.
func IsPQGroupName(name string) bool {
	switch name {
	case "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024":
		return true
	}
	return false
}

// VersionName returns "TLS1.3" etc.
func VersionName(v uint16) string {
	switch v {
	case 0x0304:
		return "TLS1.3"
	case 0x0303:
		return "TLS1.2"
	case 0x0302:
		return "TLS1.1"
	case 0x0301:
		return "TLS1.0"
	case 0x0300:
		return "SSL3.0"
	}
	return fmt.Sprintf("0x%04x", v)
}
