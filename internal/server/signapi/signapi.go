package signapi

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"time"

	"github.com/gobwas/glob"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/ssh"

	"github.com/aakso/ssh-inscribe/internal/auth"
	"github.com/aakso/ssh-inscribe/internal/keysigner"
	"github.com/aakso/ssh-inscribe/internal/util"
)

const (
	TokenLifeSecs = 120
)

type AuthenticatorListEntry struct {
	Authenticator auth.Authenticator
	Default       bool
}

type SignAPI struct {
	auth            map[string]auth.Authenticator
	authList        []AuthenticatorListEntry
	signer          *keysigner.KeySignerService
	tkey            []byte
	defaultCertLife time.Duration
	maxCertLife     time.Duration
	caChallengeLife time.Duration
	certBackdate    time.Duration
	caChallengeKey  crypto.Signer
	caAdmins        []glob.Glob
	policy          Policy
}

// Policy is the server side key policy enforced at sign time.
type Policy struct {
	// AllowSHA1Signatures permits ssh-rsa (SHA-1) certificate signatures
	// through signing_option. It only applies to RSA CA keys.
	AllowSHA1Signatures bool
	// AllowedKeyTypes restricts the accepted user key types. Empty means
	// every type that CheckUserPublicKey accepts.
	AllowedKeyTypes []string
}

func New(
	authList []AuthenticatorListEntry,
	signer *keysigner.KeySignerService,
	tkey []byte,
	defaultlife time.Duration,
	maxlife time.Duration,
	caChallengeLife time.Duration,
	policy Policy,
) *SignAPI {
	authMap := map[string]auth.Authenticator{}
	for _, v := range authList {
		authMap[v.Authenticator.Name()] = v.Authenticator
	}

	caChallengeKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err.Error())
	}
	warnAllowedKeyTypes(policy.AllowedKeyTypes)

	return &SignAPI{
		auth:            authMap,
		authList:        authList,
		signer:          signer,
		tkey:            tkey,
		defaultCertLife: defaultlife,
		maxCertLife:     maxlife,
		caChallengeLife: caChallengeLife,
		caChallengeKey:  caChallengeKey,
		policy:          policy,
	}
}

// warnAllowedKeyTypes logs entries that are not key type names. allowedKeyTypes
// is compared with ssh.PublicKey.Type(), so ssh-keygen short names ("rsa") and
// signature algorithms ("rsa-sha2-256") silently match no key at all.
func warnAllowedKeyTypes(types []string) {
	hints := map[string]string{
		"rsa":                   ssh.KeyAlgoRSA,
		"ecdsa":                 ssh.KeyAlgoECDSA384,
		"ed25519":               ssh.KeyAlgoED25519,
		util.InsecureKeyTypeDSA: "nothing, DSA is refused by the key policy",
		ssh.KeyAlgoRSASHA256:    ssh.KeyAlgoRSA,
		ssh.KeyAlgoRSASHA512:    ssh.KeyAlgoRSA,
	}
	for _, t := range types {
		if hint, ok := hints[t]; ok {
			Log.WithField("entry", t).Warnf("allowedKeyTypes holds key type names, not %q; use %q", t, hint)
		}
	}
}

// RestrictCAUpload limits CA key uploads to logins with a principal that
// matches one of the glob patterns. Without patterns any completed login may
// upload a key while none is loaded.
func (sa *SignAPI) RestrictCAUpload(patterns []string) error {
	globs := make([]glob.Glob, 0, len(patterns))
	for _, p := range patterns {
		g, err := glob.Compile(p)
		if err != nil {
			return fmt.Errorf("cannot compile CA admin principal %q: %w", p, err)
		}
		globs = append(globs, g)
	}
	sa.caAdmins = globs
	return nil
}

// isCAAdmin returns the principal that permits actx to upload the CA key.
func (sa *SignAPI) isCAAdmin(actx *auth.AuthContext) (string, bool) {
	if len(sa.caAdmins) == 0 {
		return "", true
	}
	principals, _ := auth.SplitUnsafePrincipals(actx.GetPrincipals())
	for _, p := range principals {
		for _, g := range sa.caAdmins {
			if g.Match(p) {
				return p, true
			}
		}
	}
	return "", false
}

type SignClaim struct {
	AuthContext *auth.AuthContext
	jwt.RegisteredClaims
}

func (sa *SignAPI) makeToken(actx *auth.AuthContext) *jwt.Token {
	claims := SignClaim{
		AuthContext: actx,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        util.RandB64(32), // Nonce
			NotBefore: jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Second * TokenLifeSecs)),
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
}

// SetCertBackdate makes certificates valid from d before the time of
// signing, to tolerate hosts whose clocks are behind.
func (sa *SignAPI) SetCertBackdate(d time.Duration) {
	sa.certBackdate = d
}
