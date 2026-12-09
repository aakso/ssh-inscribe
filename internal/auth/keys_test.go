package auth

import (
	"crypto/dsa" //nolint:staticcheck // used to build a 1024-bit DSA key that must be refused
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/aakso/ssh-inscribe/internal/util"
)

func TestCheckUserPublicKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  ssh.PublicKey
		ok   bool
	}{
		{name: "ed25519", key: testPublicKey(t, mustEd25519Key(t)), ok: true},
		{name: "ecdsa p256", key: testPublicKey(t, mustECDSAKey(t, elliptic.P256())), ok: true},
		{name: "ecdsa p384", key: testPublicKey(t, mustECDSAKey(t, elliptic.P384())), ok: true},
		{name: "ecdsa p521", key: testPublicKey(t, mustECDSAKey(t, elliptic.P521())), ok: true},
		{name: "rsa 2048", key: testPublicKey(t, mustRSAKey(t, 2048)), ok: true},
		{name: "rsa 3072", key: testPublicKey(t, mustRSAKey(t, 3072)), ok: true},
		{name: "rsa 1024", key: testPublicKey(t, mustRSAKey(t, 1024)), ok: false},
		{name: "dsa", key: testPublicKey(t, mustDSAKey(t)), ok: false},
		// Hardware-backed and future key types must not be blocked by a
		// deny-list that was written before they existed.
		{name: "sk-ed25519", key: fakeKey{typ: "sk-ssh-ed25519@openssh.com"}, ok: true},
		{name: "sk-ecdsa", key: fakeKey{typ: "sk-ecdsa-sha2-nistp256@openssh.com"}, ok: true},
		{name: "mldsa hybrid", key: fakeKey{typ: "ssh-mldsa44-ed25519"}, ok: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckUserPublicKey(tc.key, nil)
			if tc.ok {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestCheckUserPublicKeyAllowedKeyTypes(t *testing.T) {
	ec := testPublicKey(t, mustECDSAKey(t, elliptic.P384()))
	ed := testPublicKey(t, mustEd25519Key(t))

	assert.NoError(t, CheckUserPublicKey(ec, []string{ec.Type()}))
	assert.Error(t, CheckUserPublicKey(ed, []string{ec.Type()}), "unlisted type is refused")

	// The allowed list cannot re-enable a key type that is denied in code.
	assert.Error(t, CheckUserPublicKey(testPublicKey(t, mustDSAKey(t)), []string{util.InsecureKeyTypeDSA}))
	assert.Error(t, CheckUserPublicKey(testPublicKey(t, mustRSAKey(t, 1024)), []string{ssh.KeyAlgoRSA}))
}

func TestCheckUserPublicKeyNil(t *testing.T) {
	assert.Error(t, CheckUserPublicKey(nil, nil))
}

type fakeKey struct{ typ string }

func (f fakeKey) Type() string                            { return f.typ }
func (f fakeKey) Marshal() []byte                         { return nil }
func (f fakeKey) Verify(_ []byte, _ *ssh.Signature) error { return nil }

func testPublicKey(t *testing.T, priv any) ssh.PublicKey {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)
	return signer.PublicKey()
}

func mustEd25519Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return key
}

func mustECDSAKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	return key
}

func mustRSAKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)
	return key
}

func mustDSAKey(t *testing.T) *dsa.PrivateKey {
	t.Helper()
	var params dsa.Parameters
	require.NoError(t, dsa.GenerateParameters(&params, rand.Reader, dsa.L1024N160))
	key := &dsa.PrivateKey{PublicKey: dsa.PublicKey{Parameters: params}}
	require.NoError(t, dsa.GenerateKey(key, rand.Reader))
	return key
}
