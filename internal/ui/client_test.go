//go:build !windows

package ui

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/labstack/echo/v4"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/aakso/ssh-inscribe/internal/auth"
	"github.com/aakso/ssh-inscribe/internal/auth/backend/authmock"
	"github.com/aakso/ssh-inscribe/internal/globals"
	"github.com/aakso/ssh-inscribe/internal/keysigner"
	"github.com/aakso/ssh-inscribe/internal/server/signapi"
	"github.com/aakso/ssh-inscribe/internal/util"
)

const (
	testUser     = "alice"
	testPassword = "secret"
)

type testEnv struct {
	srv    *httptest.Server
	signer *keysigner.KeySignerService
	caPEM  []byte
	caPub  ssh.PublicKey
}

func newECDSACAKey(t *testing.T) ([]byte, ssh.PublicKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	block, err := ssh.MarshalPrivateKey(key, "test ca")
	require.NoError(t, err)
	pub, err := ssh.NewPublicKey(&key.PublicKey)
	require.NoError(t, err)
	return pem.EncodeToMemory(block), pub
}

func newCAKey(t *testing.T) ([]byte, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	block, err := ssh.MarshalPrivateKey(priv, "test ca")
	require.NoError(t, err)
	sshPub, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	return pem.EncodeToMemory(block), sshPub
}

// startServer runs the signing API with a mock authenticator over TLS. The
// CA key is loaded unless withoutCA is set.
func startServer(t *testing.T, withoutCA bool) *testEnv {
	t.Helper()
	return startServerWithCA(t, withoutCA, newCAKey)
}

func startServerWithCA(t *testing.T, withoutCA bool, caKey func(*testing.T) ([]byte, ssh.PublicKey)) *testEnv {
	t.Helper()
	signer := keysigner.New(filepath.Join(t.TempDir(), "agent.sock"), "")
	t.Cleanup(func() {
		signer.Close()
		signer.KillAgent()
	})
	require.Eventually(t, signer.AgentPing, 10*time.Second, 50*time.Millisecond, "ssh-agent did not start")

	env := &testEnv{signer: signer}
	env.caPEM, env.caPub = caKey(t)
	if !withoutCA {
		require.NoError(t, signer.AddSigningKey(env.caPEM, nil, ""))
	}

	am := &authmock.AuthMock{
		User:      testUser,
		Secret:    []byte(testPassword),
		AuthName:  "mock",
		AuthRealm: "test realm",
		AuthContext: auth.AuthContext{
			Principals: []string{testUser, "admins"},
			Extensions: map[string]string{"permit-pty": ""},
		},
	}
	sa := signapi.New(
		[]signapi.AuthenticatorListEntry{{Authenticator: am, Default: true}},
		signer, []byte("0123456789abcdef0123456789abcdef"),
		time.Hour, 24*time.Hour, time.Minute, signapi.Policy{},
	)
	e := echo.New()
	e.GET("/version", func(c echo.Context) error { return c.String(http.StatusOK, globals.Version().String()) })
	sa.RegisterRoutes(e.Group("/v1"))
	env.srv = httptest.NewTLSServer(e)
	t.Cleanup(env.srv.Close)
	return env
}

// credentials answers prompts and counts them.
type credentials struct {
	password string
	prompts  []string
}

func (cr *credentials) input(_, _, credentialType, _ string) ([]byte, error) {
	cr.prompts = append(cr.prompts, credentialType)
	switch credentialType {
	case CredentialTypeUser:
		return []byte(testUser), nil
	case CredentialTypePassword:
		return []byte(cr.password), nil
	}
	return nil, nil
}

func (env *testEnv) client(t *testing.T, cr *credentials, mod func(*Config)) *Client {
	t.Helper()
	conf := &Config{
		URL:                 env.srv.URL,
		Insecure:            true,
		Timeout:             10 * time.Second,
		GenerateKeypair:     true,
		GenerateKeypairType: "ed25519",
		Quiet:               true,
	}
	if mod != nil {
		mod(conf)
	}
	c := &Client{Config: conf, credentialInput: cr.input}
	t.Cleanup(c.Close)
	return c
}

func (env *testEnv) assertSignedByCA(t *testing.T, cert *ssh.Certificate) {
	t.Helper()
	assert.Equal(t, env.caPub.Marshal(), cert.SignatureKey.Marshal())
	assert.True(t, shallowCertChecker(cert, env.caPub))
}

func TestLogin(t *testing.T) {
	env := startServer(t, false)
	cr := &credentials{password: testPassword}
	c := env.client(t, cr, nil)

	require.NoError(t, c.Login())
	require.Len(t, c.userCerts, 1)
	cert := c.userCerts[0]
	env.assertSignedByCA(t, cert)
	assert.Equal(t, []string{testUser, "admins"}, cert.ValidPrincipals)
	assert.Contains(t, cert.Extensions, "permit-pty")
	assert.Contains(t, cert.KeyId, `subject="alice"`)
	assert.Equal(t, ssh.KeyAlgoED25519, cert.Key.Type())
	assert.Equal(t, []string{CredentialTypeUser, CredentialTypePassword}, cr.prompts)
}

func TestLoginRetriesAfterWrongPassword(t *testing.T) {
	env := startServer(t, false)
	attempts := 0
	c := env.client(t, &credentials{}, nil)
	c.credentialInput = func(_, _, credentialType, _ string) ([]byte, error) {
		if credentialType == CredentialTypeUser {
			return []byte(testUser), nil
		}
		attempts++
		if attempts == 1 {
			return []byte("wrong"), nil
		}
		return []byte(testPassword), nil
	}
	require.NoError(t, c.Login())
	assert.Equal(t, 2, attempts)
	assert.Len(t, c.userCerts, 1)
}

func TestLoginPrincipalFilters(t *testing.T) {
	env := startServer(t, false)

	c := env.client(t, &credentials{password: testPassword}, func(conf *Config) { conf.IncludePrincipals = "adm*" })
	require.NoError(t, c.Login())
	assert.Equal(t, []string{"admins"}, c.userCerts[0].ValidPrincipals)

	c = env.client(t, &credentials{password: testPassword}, func(conf *Config) { conf.ExcludePrincipals = "adm*" })
	require.NoError(t, c.Login())
	assert.Equal(t, []string{testUser}, c.userCerts[0].ValidPrincipals)

	c = env.client(t, &credentials{password: testPassword}, func(conf *Config) { conf.IncludePrincipals = "nomatch" })
	err := c.Login()
	require.Error(t, err, "a certificate without principals must not be issued")
	assert.Contains(t, err.Error(), "403")
}

func TestLoginCertLifetime(t *testing.T) {
	env := startServer(t, false)
	c := env.client(t, &credentials{password: testPassword}, func(conf *Config) { conf.CertLifetime = 10 * time.Minute })
	require.NoError(t, c.Login())
	validFor := time.Until(util.CertTime(c.userCerts[0].ValidBefore))
	assert.InDelta(t, (10 * time.Minute).Seconds(), validFor.Seconds(), 5)

	c = env.client(t, &credentials{password: testPassword}, func(conf *Config) { conf.CertLifetime = 48 * time.Hour })
	assert.Error(t, c.Login(), "lifetime above the server maximum")
}

func TestLoginWritesFilesAndReusesValidCertificate(t *testing.T) {
	env := startServer(t, false)
	identity := filepath.Join(t.TempDir(), "id_test")
	// A pre-existing, too permissive file must end up private
	require.NoError(t, os.WriteFile(identity, []byte("old"), 0o644)) //nolint:gosec // permissive on purpose, see above

	cr := &credentials{password: testPassword}
	c := env.client(t, cr, func(conf *Config) {
		conf.IdentityFile = identity
		conf.WriteCert = true
	})
	require.NoError(t, c.Login())

	fi, err := os.Stat(identity)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	for _, f := range []string{identity + ".pub", identity + "-cert.pub"} {
		_, err := os.Stat(f)
		assert.NoError(t, err, f)
	}
	signer, err := ssh.NewSignerFromKey(c.userPrivateKey)
	require.NoError(t, err)
	assert.Equal(t, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))),
		opensshPublicKey(t, identity), "OpenSSH loads the written key")

	// Without --generate the existing key and its valid certificate are used
	// without logging in again.
	cr2 := &credentials{password: testPassword}
	c2 := env.client(t, cr2, func(conf *Config) {
		conf.IdentityFile = identity
		conf.GenerateKeypair = false
	})
	require.NoError(t, c2.Login())
	assert.Empty(t, cr2.prompts, "no login expected while the certificate is valid")
	require.Len(t, c2.userCerts, 1)
	env.assertSignedByCA(t, c2.userCerts[0])

	// --renew forces a new certificate for the same key
	cr3 := &credentials{password: testPassword}
	c3 := env.client(t, cr3, func(conf *Config) {
		conf.IdentityFile = identity
		conf.GenerateKeypair = false
		conf.AlwaysRenew = true
	})
	require.NoError(t, c3.Login())
	assert.NotEmpty(t, cr3.prompts)
	assert.Equal(t, c2.userCerts[0].Key.Marshal(), c3.userCerts[0].Key.Marshal())
}

// serveKeyring exposes an in-memory agent on a unix socket and points
// SSH_AUTH_SOCK at it.
func serveKeyring(t *testing.T) agent.Agent {
	t.Helper()
	keyring := agent.NewKeyring()
	sock := filepath.Join(t.TempDir(), "agent.sock")
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = agent.ServeAgent(keyring, conn)
			}()
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sock)
	return keyring
}

func TestLoginWithAgent(t *testing.T) {
	env := startServer(t, false)
	keyring := serveKeyring(t)

	cr := &credentials{password: testPassword}
	c := env.client(t, cr, func(conf *Config) { conf.UseAgent = true })
	require.NoError(t, c.Login())

	keys, err := keyring.List()
	require.NoError(t, err)
	var certs, plain int
	for _, k := range keys {
		assert.Equal(t, AgentComment, k.Comment)
		if strings.Contains(k.Format, "-cert-") {
			certs++
		} else {
			plain++
		}
	}
	assert.Equal(t, 1, certs)
	assert.Equal(t, 1, plain)

	// A valid certificate on the agent is reused
	cr2 := &credentials{password: testPassword}
	c2 := env.client(t, cr2, func(conf *Config) { conf.UseAgent = true })
	require.NoError(t, c2.Login())
	assert.Empty(t, cr2.prompts)

	// Logout removes the certificate and the key we added
	c3 := env.client(t, &credentials{}, func(conf *Config) { conf.UseAgent = true })
	require.NoError(t, c3.Logout())
	keys, err = keyring.List()
	require.NoError(t, err)
	assert.Empty(t, keys)
}

// TestLoginWithECDSACAAndAgent covers certificate discovery, reuse and cleanup
// with an ECDSA CA key.
func TestLoginWithECDSACAAndAgent(t *testing.T) {
	env := startServerWithCA(t, false, newECDSACAKey)
	keyring := serveKeyring(t)

	conf := func(c *Config) {
		c.UseAgent = true
		// the new client default
		c.GenerateKeypairType = "ecdsa"
	}
	cr := &credentials{password: testPassword}
	c := env.client(t, cr, conf)
	require.NoError(t, c.Login())
	require.Len(t, c.userCerts, 1)
	assert.Equal(t, ssh.KeyAlgoECDSA384, c.userCerts[0].Key.Type())
	assert.Equal(t, ssh.KeyAlgoECDSA384, c.userCerts[0].Signature.Format)
	env.assertSignedByCA(t, c.userCerts[0])

	// The valid certificate on the agent is discovered and reused
	cr2 := &credentials{password: testPassword}
	c2 := env.client(t, cr2, conf)
	require.NoError(t, c2.Login())
	assert.Empty(t, cr2.prompts)
	require.Len(t, c2.userCerts, 1)

	// Logout removes our key and certificate
	c3 := env.client(t, &credentials{}, func(c *Config) {
		c.UseAgent = true
		c.GenerateKeypairType = "ecdsa"
	})
	require.NoError(t, c3.Logout())
	keys, err := keyring.List()
	require.NoError(t, err)
	assert.Empty(t, keys)
}

func TestCloseIsIdempotent(t *testing.T) {
	serveKeyring(t)
	hook := logtest.NewLocal(Log.Logger)
	t.Cleanup(hook.Reset)

	c := &Client{Config: &Config{}}
	require.NoError(t, c.connectAgent())
	c.Close()
	c.Close() // sshi exec closes explicitly and again when returning
	assert.Empty(t, hook.AllEntries(), "a second Close must not log errors")
}

// --debug must not print passwords or session tokens.
func TestDebugOutputIsRedacted(t *testing.T) {
	env := startServer(t, false)
	var out bytes.Buffer
	c := env.client(t, &credentials{password: testPassword}, func(conf *Config) { conf.Debug = true })
	require.NoError(t, c.initREST())
	c.rest.SetLogger(bufLogger{&out})
	require.NoError(t, c.authenticate())
	require.NoError(t, c.discoverCA())
	require.NoError(t, c.generate())
	require.NoError(t, c.sign())

	log := out.String()
	require.Contains(t, log, "/v1/sign", "debug output expected")
	assert.Contains(t, log, redacted)
	assert.NotContains(t, log, "Basic ")
	assert.NotContains(t, log, string(c.signerToken), "session token")
	assert.NotContains(t, log, base64.StdEncoding.EncodeToString([]byte(testUser+":"+testPassword)))
}

func TestDebugOutputIsEscaped(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// net/http refuses control characters in headers, but not 8-bit CSI
		w.Header().Set("X-Evil", "a\x9b2J")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("line1\nbad\x1b[2J"))
	}))
	t.Cleanup(srv.Close)
	var out bytes.Buffer
	c := &Client{Config: &Config{URL: srv.URL, Insecure: true, Timeout: 5 * time.Second, Debug: true}}
	require.NoError(t, c.initREST())
	c.rest.SetLogger(bufLogger{&out})
	res, err := c.newReq().Get(c.urlFor("ca"))
	require.NoError(t, err)

	log := out.String()
	require.Contains(t, log, "line1\nbad", "newlines are kept")
	assert.NotContains(t, log, "\x1b")
	assert.Contains(t, log, `bad\x1b[2J`)
	assert.NotContains(t, log, "\x9b")
	assert.Contains(t, log, `a\x9b2J`)
	assert.Equal(t, "a\x9b2J", res.Header().Get("X-Evil"), "the response itself is not modified")
}

type bufLogger struct{ b *bytes.Buffer }

func (l bufLogger) Errorf(f string, v ...any) { fmt.Fprintf(l.b, f, v...) }
func (l bufLogger) Warnf(f string, v ...any)  { fmt.Fprintf(l.b, f, v...) }
func (l bufLogger) Debugf(f string, v ...any) { fmt.Fprintf(l.b, f, v...) }

func TestGetCAAndVersion(t *testing.T) {
	env := startServer(t, false)
	c := env.client(t, &credentials{}, nil)
	ca, err := c.GetCA()
	require.NoError(t, err)
	assert.Equal(t, env.caPub.Marshal(), ca.Marshal())

	ver, err := c.GetServerVersion()
	require.NoError(t, err)
	assert.Equal(t, globals.Version(), ver)

	authenticators, err := c.GetAuthenticators()
	require.NoError(t, err)
	require.Len(t, authenticators, 1)
	assert.Equal(t, "mock", authenticators[0].AuthenticatorName)
}

func TestLoginUnknownAuthEndpoint(t *testing.T) {
	env := startServer(t, false)
	c := env.client(t, &credentials{password: testPassword}, func(conf *Config) { conf.LoginAuthEndpoints = []string{"nope"} })
	assert.ErrorContains(t, c.Login(), "unknown auth endpoint")
}

func TestAddCA(t *testing.T) {
	env := startServer(t, true)
	caFile := filepath.Join(t.TempDir(), "ca")
	require.NoError(t, os.WriteFile(caFile, env.caPEM, 0o600))

	assert.False(t, env.signer.Ready())
	c := env.client(t, &credentials{password: testPassword}, func(conf *Config) { conf.CAKeyFile = caFile })
	require.NoError(t, c.AddCA())
	assert.True(t, env.signer.Ready())

	pub, err := env.signer.GetPublicKey()
	require.NoError(t, err)
	assert.Equal(t, env.caPub.Marshal(), pub.Marshal())
}

func TestInitRESTValidation(t *testing.T) {
	for name, conf := range map[string]*Config{
		"empty url":        {},
		"invalid url":      {URL: "http://[::1"},
		"negative retries": {URL: "https://example.com", Retries: -1},
	} {
		c := &Client{Config: conf}
		assert.Error(t, c.initREST(), name)
	}
}

func TestShallowCertChecker(t *testing.T) {
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ca, err := ssh.NewSignerFromKey(caPriv)
	require.NoError(t, err)
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	other, err := ssh.NewSignerFromKey(otherPriv)
	require.NoError(t, err)
	userPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	userKey, err := ssh.NewPublicKey(userPub)
	require.NoError(t, err)

	now := util.CertTimestamp(time.Now())
	mk := func(after, before uint64, signer ssh.Signer) *ssh.Certificate {
		cert := &ssh.Certificate{
			Key:             userKey,
			CertType:        ssh.UserCert,
			ValidPrincipals: []string{"alice"},
			ValidAfter:      after,
			ValidBefore:     before,
		}
		require.NoError(t, cert.SignCert(rand.Reader, signer))
		return cert
	}
	assert.True(t, shallowCertChecker(mk(now-60, now+60, ca), ca.PublicKey()), "valid")
	assert.True(t, shallowCertChecker(mk(0, ssh.CertTimeInfinity, ca), ca.PublicKey()), "valid forever")
	assert.False(t, shallowCertChecker(mk(now-120, now-60, ca), ca.PublicKey()), "expired")
	assert.False(t, shallowCertChecker(mk(now+60, now+120, ca), ca.PublicKey()), "not yet valid")
	assert.False(t, shallowCertChecker(mk(now-60, now+60, other), ca.PublicKey()), "other CA")

	tampered := mk(now-60, now+60, ca)
	tampered.ValidPrincipals = []string{"root"}
	assert.False(t, shallowCertChecker(tampered, ca.PublicKey()), "signature no longer matches")
}

func TestPrintCertificate(t *testing.T) {
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ca, err := ssh.NewSignerFromKey(caPriv)
	require.NoError(t, err)
	cert := &ssh.Certificate{
		Key: ca.PublicKey(), CertType: ssh.UserCert, KeyId: "kid",
		ValidPrincipals: []string{"p1", "p2"}, ValidBefore: ssh.CertTimeInfinity,
		Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}},
	}
	require.NoError(t, cert.SignCert(rand.Reader, ca))

	c := &Client{ca: ca.PublicKey()}
	var out bytes.Buffer
	require.NoError(t, c.printCertificate(&out, cert))
	s := out.String()
	for _, want := range []string{"KeyId: kid", "Valid to: forever", "p1", "p2", "permit-pty", ssh.FingerprintSHA256(ca.PublicKey())} {
		assert.Contains(t, s, want)
	}
	assert.NotContains(t, s, "expires in")

	// Strings in the certificate come from the server
	cert.KeyId = "kid\x1b]0;owned\x07"
	cert.ValidPrincipals = []string{"p1\r\x1b[2K"}
	cert.Extensions = map[string]string{"x\x1b[31m": "\x1b[0m"}
	out.Reset()
	require.NoError(t, c.printCertificate(&out, cert))
	s = out.String()
	assert.NotContains(t, s, "\x1b")
	assert.NotContains(t, s, "\r")
	assert.Contains(t, s, `KeyId: kid\x1b]0;owned\x07`)
}

func TestServerErrorMessageIsEscaped(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("bad\x1b]52;c;AAAA\x07"))
	}))
	t.Cleanup(srv.Close)
	c := &Client{Config: &Config{URL: srv.URL, Insecure: true, Timeout: 5 * time.Second}}
	require.NoError(t, c.initREST())
	err := c.discoverCA()
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "\x1b")
	assert.Contains(t, err.Error(), `bad\x1b]52;c;AAAA\x07`)
}

func TestParsePrivateKey(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	plain, err := ssh.MarshalPrivateKey(priv, "")
	require.NoError(t, err)
	encrypted, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("pw"))
	require.NoError(t, err)

	prompts := 0
	c := &Client{credentialInput: func(_, _, _, _ string) ([]byte, error) {
		prompts++
		return []byte("pw"), nil
	}}
	_, err = c.parsePrivateKey(pem.EncodeToMemory(plain), "test")
	require.NoError(t, err)
	assert.Equal(t, 0, prompts)

	_, err = c.parsePrivateKey(pem.EncodeToMemory(encrypted), "test")
	require.NoError(t, err)
	assert.Equal(t, 1, prompts)

	c.credentialInput = func(_, _, _, _ string) ([]byte, error) {
		prompts++
		return []byte("wrong"), nil
	}
	prompts = 0
	_, err = c.parsePrivateKey(pem.EncodeToMemory(encrypted), "test")
	assert.Error(t, err)
	assert.Equal(t, 1, prompts, "only one attempt")

	_, err = c.parsePrivateKey([]byte("garbage"), "test")
	assert.Error(t, err)
}

func TestIsWebURL(t *testing.T) {
	for _, u := range []string{"https://idp.example.com/auth?x=1", "http://localhost:8080/cb"} {
		assert.True(t, isWebURL(u), u)
	}
	for _, u := range []string{"", "file:///etc/passwd", "javascript:alert(1)", "ms-settings:", "smb://host/share", "https:///nohost", "%"} {
		assert.False(t, isWebURL(u), u)
	}
}

func TestCapitalize(t *testing.T) {
	for in, want := range map[string]string{"password": "Password", "pin": "Pin", "": "", "älä": "Älä"} {
		assert.Equal(t, want, capitalize(in))
	}
}

func TestAskPass(t *testing.T) {
	dir := t.TempDir()
	write := func(name, script string) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o700)) //nolint:gosec // test helper script must be executable
		return p
	}

	t.Setenv("SSH_ASKPASS", write("pw", `printf 'hunter2\n'`))
	assert.Equal(t, []byte("hunter2"), askPass("prompt"))

	t.Setenv("SSH_ASKPASS", write("empty", `exit 0`))
	assert.Empty(t, askPass("prompt"), "empty output must not panic")

	t.Setenv("SSH_ASKPASS", write("fail", `exit 1`))
	assert.Nil(t, askPass("prompt"))

	t.Setenv("SSH_ASKPASS", filepath.Join(dir, "missing"))
	assert.Nil(t, askPass("prompt"))
}

// opensshPublicKey derives the public key from a private key file with
// ssh-keygen, i.e. checks that OpenSSH can load the file.
func opensshPublicKey(t *testing.T, file string) string {
	t.Helper()
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not found")
	}
	out, err := exec.CommandContext(t.Context(), keygen, "-y", "-f", file).CombinedOutput() //nolint:gosec // ssh-keygen from PATH with a test file
	require.NoError(t, err, string(out))
	return strings.TrimSpace(string(out))
}

func TestMarshalPrivateKeyLoadableByOpenSSH(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	for name, key := range map[string]any{
		"ed25519":         edKey,
		"ed25519 pointer": &edKey,
		"rsa":             rsaKey,
	} {
		t.Run(name, func(t *testing.T) {
			content, err := marshalPrivateKey(key)
			require.NoError(t, err)
			file := filepath.Join(t.TempDir(), "id")
			require.NoError(t, os.WriteFile(file, content, 0o600))

			signer, err := ssh.NewSignerFromKey(key)
			require.NoError(t, err)
			want := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
			assert.Equal(t, want, opensshPublicKey(t, file))

			// The server parses uploaded CA keys with x/crypto
			_, err = ssh.ParseRawPrivateKey(content)
			assert.NoError(t, err)
		})
	}
}

func TestTerminalSafeLogger(t *testing.T) {
	var b bytes.Buffer
	l := &terminalSafeLogger{l: log.New(&b, "", 0)}
	l.Debugf("STATUS       : %s", "500 Bad\x1b[2JStatus\r\nnext line\n\tUser-Agent: x")

	out := b.String()
	assert.NotContains(t, out, "\x1b")
	assert.NotContains(t, out, "\r")
	assert.Contains(t, out, `\x1b[2J`)
	assert.Contains(t, out, "next line")
	assert.Contains(t, out, "\tUser-Agent: x", "tabs for indentation are kept")
}

func TestInitRESTInstallsDebugLogger(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	var out bytes.Buffer
	old := newDebugLogger
	newDebugLogger = func() resty.Logger { return bufLogger{&out} }
	t.Cleanup(func() { newDebugLogger = old })

	c := &Client{Config: &Config{URL: srv.URL, Insecure: true, Timeout: 5 * time.Second, Debug: true}}
	require.NoError(t, c.initREST())
	_, err := c.newReq().Get(c.urlFor("ca"))
	require.NoError(t, err)
	assert.Contains(t, out.String(), "STATUS", "initREST must install the escaping debug logger")
}

func TestServerMessage(t *testing.T) {
	res := (&resty.Response{RawResponse: &http.Response{}}).SetBody([]byte("{\"message\":\"no principals\"}\r\n"))
	assert.JSONEq(t, `{"message":"no principals"}`, serverMessage(res))

	res = (&resty.Response{RawResponse: &http.Response{}}).SetBody([]byte("bad\x1b[2Jthing\n"))
	assert.Equal(t, `bad\x1b[2Jthing`, serverMessage(res))
}

type stubListAgent struct {
	agent.Agent
	keys []*agent.Key
}

func (s *stubListAgent) List() ([]*agent.Key, error) {
	return s.keys, nil
}

func TestIterAgentKeysSkipsUnsupported(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sshPub, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)

	dsaBlob := ssh.Marshal(struct {
		Type string
		Body []byte
	}{Type: "ssh-dss", Body: []byte{1, 2, 3}})
	stub := &stubListAgent{keys: []*agent.Key{
		{Format: "ssh-dss", Blob: dsaBlob, Comment: "legacy-dsa"},
		{Format: sshPub.Type(), Blob: sshPub.Marshal(), Comment: "good-key"},
	}}

	var seen []string
	err = iterAgentKeys(stub, func(key ssh.PublicKey, comment string) error {
		seen = append(seen, key.Type()+":"+comment)
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{ssh.KeyAlgoED25519 + ":good-key"}, seen)
}

// TestStaleKeySizeDoesNotBreakLoginAndClear covers an upgrade trap: a key size that
// only made sense for the old RSA default (SSH_INSCRIBE_GENKEY_SIZE=4096) must
// not break logins and logouts that do not generate a key at all.
func TestStaleKeySizeDoesNotBreakLoginAndClear(t *testing.T) {
	env := startServer(t, false)
	serveKeyring(t)
	identity := filepath.Join(t.TempDir(), "id_test")

	cr := &credentials{password: testPassword}
	c := env.client(t, cr, func(conf *Config) {
		conf.IdentityFile = identity
		conf.WriteCert = true
	})
	require.NoError(t, c.Login())

	cr2 := &credentials{password: testPassword}
	c2 := env.client(t, cr2, func(conf *Config) {
		conf.IdentityFile = identity
		conf.GenerateKeypair = false
		conf.GenerateKeypairType = "ecdsa"
		conf.GenerateKeypairSize = 4096
		conf.UseAgent = true
	})
	require.NoError(t, c2.Login())
	assert.Empty(t, cr2.prompts, "no login expected while the certificate is valid")
	require.NoError(t, c2.Logout())
}
