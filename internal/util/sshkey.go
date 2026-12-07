package util

import (
	"crypto/rsa"
	"math"
	"time"

	"golang.org/x/crypto/ssh"
)

// DefaultRSAKeyAlgorithm is the default algorithm with RSA keys.
const DefaultRSAKeyAlgorithm = ssh.KeyAlgoRSASHA256

// InsecureKeyTypeDSA is the ssh-dss key type name. x/crypto deprecates its own
// constant and OpenSSH 10.0 removed DSA; the name is only needed to refuse it.
const InsecureKeyTypeDSA = "ssh-dss"

// SignatureFormatFromSigningOptionAndCA returns the signature format of a
// certificate signed by ca. Only an RSA CA key can sign with a different
// algorithm than its own key type, so for every other key type the signing
// option does not apply and the CA key type is also the signature format.
func SignatureFormatFromSigningOptionAndCA(opt string, ca ssh.PublicKey) string {
	switch {
	case ca == nil:
		return opt
	case ca.Type() == ssh.KeyAlgoRSA:
		if opt == "" {
			return DefaultRSAKeyAlgorithm
		}
		return opt
	default:
		return ca.Type()
	}
}

// RSAKeyBits returns the RSA modulus size of key in bits. ok is false when key
// is not an RSA key.
func RSAKeyBits(key ssh.PublicKey) (bits int, ok bool) {
	cpk, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return 0, false
	}
	rk, ok := cpk.CryptoPublicKey().(*rsa.PublicKey)
	if !ok || rk.N == nil {
		return 0, false
	}
	return rk.N.BitLen(), true
}

// maxCertTime is used for certificate timestamps beyond what time.Time can
// represent, e.g. ssh.CertTimeInfinity.
var maxCertTime = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

// CertTimestamp converts t to an OpenSSH certificate timestamp. Times before
// the epoch are clamped to 0.
func CertTimestamp(t time.Time) uint64 {
	s := t.Unix()
	if s < 0 {
		return 0
	}
	return uint64(s)
}

// CertTime converts an OpenSSH certificate timestamp to time.Time.
func CertTime(v uint64) time.Time {
	if v > math.MaxInt64 || int64(v) >= maxCertTime.Unix() {
		return maxCertTime
	}
	return time.Unix(int64(v), 0)
}

// AgentLifetime returns the ssh-agent lifetime constraint in seconds for a
// certificate. 0 (no constraint) is only returned for certificates that
// never expire; already expired certificates get the shortest lifetime.
func AgentLifetime(cert *ssh.Certificate, now time.Time) uint32 {
	if cert.ValidBefore == ssh.CertTimeInfinity {
		return 0
	}
	nowTS := CertTimestamp(now)
	if cert.ValidBefore <= nowTS {
		return 1
	}
	remaining := cert.ValidBefore - nowTS
	if remaining > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(remaining)
}
