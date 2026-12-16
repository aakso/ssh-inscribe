package auth

import (
	"errors"
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/aakso/ssh-inscribe/internal/util"
)

// MinUserRSAKeyBits is the smallest RSA key size accepted for a user key that
// gets certified. It is intentionally stricter than sshd's RequiredRSASize
// default of 1024 bits: the CA should not issue certificates that only work on
// hosts with weakened settings.
const MinUserRSAKeyBits = 2048

// CheckUserPublicKey reports whether a user public key may be certified.
//
// Weak key types are denied in code and cannot be enabled by configuration.
// allowedKeyTypes can only narrow the accepted set further, so a mistake in
// the configuration cannot re-enable DSA, and key types added to OpenSSH later
// (for example post-quantum keys) are accepted without a code change.
func CheckUserPublicKey(key ssh.PublicKey, allowedKeyTypes []string) error {
	if key == nil {
		return errors.New("missing public key")
	}
	if key.Type() == util.InsecureKeyTypeDSA {
		return fmt.Errorf("user key type %q is not accepted: DSA support was removed in OpenSSH 10.0", key.Type())
	}
	if bits, ok := util.RSAKeyBits(key); ok && bits < MinUserRSAKeyBits {
		return fmt.Errorf("RSA user key of %d bits is too small, the minimum is %d bits", bits, MinUserRSAKeyBits)
	}
	if len(allowedKeyTypes) > 0 && !slices.Contains(allowedKeyTypes, key.Type()) {
		return fmt.Errorf("user key type %q is not allowed by the server configuration", key.Type())
	}
	return nil
}
