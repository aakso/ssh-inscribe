package ui

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/aakso/ssh-inscribe/internal/util"
)

func TestGeneratedKeyType(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  string
		size int
		want string
		err  bool
	}{
		{name: "ecdsa default size", typ: "ecdsa", want: ssh.KeyAlgoECDSA384},
		{name: "ecdsa explicit default", typ: "ecdsa", size: 384, want: ssh.KeyAlgoECDSA384},
		{name: "ecdsa 256", typ: "ecdsa", size: 256, want: ssh.KeyAlgoECDSA256},
		{name: "ecdsa 521", typ: "ecdsa", size: 521, want: ssh.KeyAlgoECDSA521},
		{name: "case insensitive", typ: "ECDSA", size: 384, want: ssh.KeyAlgoECDSA384},
		{name: "ecdsa wrong size", typ: "ecdsa", size: 2048, err: true},
		{name: "ed25519", typ: "ed25519", want: ssh.KeyAlgoED25519},
		{name: "rsa", typ: "rsa", want: ssh.KeyAlgoRSA},
		{name: "rsa keeps size", typ: "rsa", size: 4096, want: ssh.KeyAlgoRSA},
		{name: "no type", typ: "", want: ""},
		{name: "dsa is not offered", typ: "dsa", err: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := &Config{GenerateKeypairType: tc.typ, GenerateKeypairSize: tc.size}
			got, err := conf.GeneratedKeyType()
			if tc.err {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestGenerateKeypair covers generation and writing of ad-hoc keys for every
// supported type. The written key must be loadable again and acceptable to an
// agent, which is what sshi ssh relies on.
func TestGenerateKeypair(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  string
		size int
		want string
	}{
		{name: "ecdsa default", typ: "ecdsa", want: ssh.KeyAlgoECDSA384},
		{name: "ecdsa 256", typ: "ecdsa", size: 256, want: ssh.KeyAlgoECDSA256},
		{name: "ecdsa 521", typ: "ecdsa", size: 521, want: ssh.KeyAlgoECDSA521},
		{name: "ed25519", typ: "ed25519", want: ssh.KeyAlgoED25519},
		{name: "rsa", typ: "rsa", want: ssh.KeyAlgoRSA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Client{Config: &Config{
				GenerateKeypair:     true,
				GenerateKeypairType: tc.typ,
				GenerateKeypairSize: tc.size,
			}}
			require.NoError(t, c.generate())

			signer, err := ssh.NewSignerFromKey(c.userPrivateKey)
			require.NoError(t, err)
			assert.Equal(t, tc.want, signer.PublicKey().Type())
			if tc.typ == "rsa" {
				bits, ok := util.RSAKeyBits(signer.PublicKey())
				assert.True(t, ok)
				assert.Equal(t, DefaultRSABits, bits, "the default RSA size matches ssh-keygen")
			}

			keyType, err := c.Config.GeneratedKeyType()
			require.NoError(t, err)
			assert.Equal(t, tc.want, keyType)

			written, err := marshalPrivateKey(c.userPrivateKey)
			require.NoError(t, err)
			parsed, err := ssh.ParseRawPrivateKey(written)
			require.NoError(t, err, "the written key must be parseable")
			require.NoError(t, agent.NewKeyring().Add(agent.AddedKey{PrivateKey: parsed}))
		})
	}
}

func TestGenerateRejectsWeakRSA(t *testing.T) {
	c := &Client{Config: &Config{
		GenerateKeypair:     true,
		GenerateKeypairType: "rsa",
		GenerateKeypairSize: 1024,
	}}
	assert.Error(t, c.generate(), "the server refuses RSA keys below 2048 bits")
}

func TestGenerateRejectsUnknownType(t *testing.T) {
	c := &Client{Config: &Config{GenerateKeypair: true, GenerateKeypairType: "dsa"}}
	assert.Error(t, c.generate())
}
