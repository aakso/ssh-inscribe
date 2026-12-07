package signapi

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // a DSA user key must be refused by the policy
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ScaleFT/sshkeys"
	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/aakso/ssh-inscribe/internal/auth"
	"github.com/aakso/ssh-inscribe/internal/auth/backend/authmock"
	"github.com/aakso/ssh-inscribe/internal/keysigner"
	"github.com/aakso/ssh-inscribe/internal/logging"
	"github.com/aakso/ssh-inscribe/internal/util"
)

var (
	// testCaPublic     = []byte(`ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDJrN8GEW7E0zsAUQN5xeaDSxo1KEUuIw4yMgLqeBKtyU80UCkJBhXF9K2boukTCUSkZinJOmCQBmDQxaMOT/k52NSMCQzGqzjBeiMxdflR75cgoAFgDL8fzkWfFWP6P/psVC/AeIwiPHHk4Kv4DYuDKgreB+8kMK8nHezoo6q4nxSaRO1zWa4kq17ce7ioMIrbZw0ALIB0rfM9+nahAGFbGrZxcUjtqAM7VGZWrVup9ALpDhnflmkyYTAKBVSGVnvQehqFXuK1xpaQ3avZHl085O2/wi4M8jeDpPpawXyoGr/UzCj+OWBsbIYh04MUqbrLWDWzJsE653VGGebo7jZd test-ca`)
	testCaPrivatePem = []byte(`-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAyazfBhFuxNM7AFEDecXmg0saNShFLiMOMjIC6ngSrclPNFAp
CQYVxfStm6LpEwlEpGYpyTpgkAZg0MWjDk/5OdjUjAkMxqs4wXojMXX5Ue+XIKAB
YAy/H85FnxVj+j/6bFQvwHiMIjxx5OCr+A2LgyoK3gfvJDCvJx3s6KOquJ8UmkTt
c1muJKte3Hu4qDCK22cNACyAdK3zPfp2oQBhWxq2cXFI7agDO1RmVq1bqfQC6Q4Z
35ZpMmEwCgVUhlZ70HoahV7itcaWkN2r2R5dPOTtv8IuDPI3g6T6WsF8qBq/1Mwo
/jlgbGyGIdODFKm6y1g1sybBOud1Rhnm6O42XQIDAQABAoIBAG3BCLaysgentQpd
DHku/F4jdyXKvqt3JHiowvF7Wx782X/syAhDKYJLwFdc918GwjZ96uu6O2bmMbYs
eKqHV2jl2fZDzpIoCIEyyQhX3dF7hFGbAmSVS0Yx6a3D5F8ChnSB9GLYt9rB7nHS
24PpSy2cqcFfrAOUAx5UqOOKfpRt91MieRix9PIcjyvrWgVOn8b3gpPRIg7sFK04
RpHv97Qq/8uYYk9P/+KGPgmgyun53RkC3AIlm8bcgMi/D2DZrAMPlU3lKQ3s1UDr
nJm30FW6R3d9d7/L0jZ0lqnBGzQuKxjqY66f25eAw15TtihSWx382TopCXWmakl0
I4rzCAECgYEA6Mp0PxSSbXegPCq6PzpFXPUm9v49LLVB/muLKAdSLinlTRe2lPqF
zLzDuvHXHyETNsEzbgUAtRaN9MgDJ6s254zDjoKN+aFi/5ZDa05WGINBri636qkH
+eCtbaedt+Iz/HBebDNdMmFJbktwwwoGIf06Sg5+NBRImPwrt7giQ10CgYEA3chA
VfnAc2SjbD9/T4kaakf8sMra8X+5y1NW6zAFU1VAAY5/neM9b71w3kU4ZRVMEVes
H64vriIrD3cCgSbMKwUN+6vN+aNTnjrsRJwI1rVl/+M7gfwzRERNOqCfdlrFgcfB
5iDz6GVJWBHwRtMCFpWzS0zm4qHkLue1KFInjwECgYEAmdJVV+1XCGB4j+lH4km1
1cPkOGcssyMedWhIrm2P/xMOAo/9xJl52hyNVTVCib5IPPES88r4ebBqoumbNBYt
lHluKvfXqrDagrqe2AQOXeo1d0xFmRiSPaoZzxBn5j7hTRhPPD4Agi7I38mXvDke
bk0uvAqxl+YjRnuyw5Y3hb0CgYBu6p+CYA2nqEUy9e6t0Futm6L8p/cnoEFDNsLZ
jIKdUp1YKfQY+nTXVV8FSokRxLzuT3J9xZeC9wOiEFroTIb/XN/JZfr1RoGjOMTA
62hgOQhyGSrBr2fUVHRrRbl6b5sndMe8V+6j40PzD8WjJhR9RxEML8Goxl5gNvGa
4Lt4AQKBgHEqMIRDxr9RYbXSlRZqtJRvlN173YbBAdLVg/VUz8jxqXBcQl2AA9Fm
D5sRPJP9cTEWfmrxeZAETGhWxQkQQU956NJdXnLVOCopi2J1rD/Y2waUvGoihSuX
BOKQEAfMgR02w/4NuPb3mX27mk74/MKvR4ixv2zK6ExBL4u4ICdS
-----END RSA PRIVATE KEY-----`)
	testUserPublic                   = []byte(`ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC32gyZOLC0RHDntCk+0T5pDNYYytfmP/Jzx+tpqNGEuCWnOV9PwBLdRPT2SNIzCq1GBQWYg63GZ4qWbuvSBvo904Y69q0RWugbcNjpclzkJGT0Bl50l/ppeuJ8wLVFnguCH92E2ja/8tiIPtetKGmFDdSTETIRshGUE6PnuPy2/1BL1ES55XfOGLcvzf/yDi+JeuwQqWi8YMxAIm8ug0yn4GPBPK/MNpnMG3AQmwmviQT6nC6Ky/B9VJk2418v++lAgKRXwyqUeaHd2jAj+5lQ72zc3mZjwFnwTZJWySaGtqxQea9l1wYOhZOEyV4+KOgfLoZ3ps+vmMLGSxmnGmAj user`)
	fakeAuthContext auth.AuthContext = auth.AuthContext{
		Principals:      genFakePrincipals(),
		CriticalOptions: map[string]string{"test": "fake"},
		AuthMeta:        map[string]any{auth.MetaAuditID: "fake"},
	}

	authenticator *authmock.AuthMock = &authmock.AuthMock{
		User:        "test",
		Secret:      []byte("test"),
		AuthName:    "testauth",
		AuthRealm:   "testrealm",
		AuthContext: fakeAuthContext,
	}
	signingKey          = []byte("testkey")
	caChallengeLifetime = 3 * time.Second
)

// genNumPrincipals sets the number of principals to test. OpenSSH has SSHKEY_CERT_MAX_PRINCIPALS set to 256.
const genNumPrincipals = 257

func genFakePrincipals() []string {
	principals := make([]string, 0, genNumPrincipals)
	for i := range genNumPrincipals {
		principals = append(principals, fmt.Sprintf("fake%d", i))
	}
	return principals
}

func TestMain(m *testing.M) {
	logging.SetLevel(logrus.DebugLevel)
	os.Exit(m.Run())
}

func withAPI(t *testing.T, fn func(e *echo.Echo, signapi *SignAPI)) {
	t.Helper()
	withAPIPolicy(t, Policy{}, fn)
}

func withAPIPolicy(t *testing.T, policy Policy, fn func(e *echo.Echo, signapi *SignAPI)) {
	t.Helper()
	signer := keysigner.New(filepath.Join(t.TempDir(), "agent.sock"), "")
	for range 3 {
		if signer.AgentPing() {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !signer.AgentPing() {
		panic("ssh-agent not responding")
	}
	if err := signer.RemoveAllKeys(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "warning: cannot remove keys: %v\n", err)
	}
	auths := []AuthenticatorListEntry{
		{
			Authenticator: authenticator,
			Default:       false,
		},
	}
	echo := echo.New()
	signapi := New(auths, signer, signingKey, 1*time.Hour, 24*time.Hour, caChallengeLifetime, policy)
	signapi.RegisterRoutes(echo.Group("/v1"))
	// Give keysigner some time to initialize
	time.Sleep(50 * time.Millisecond)
	fn(echo, signapi)
	signer.Close()
	signer.KillAgent()
}

func TestDiscovery(t *testing.T) {
	withAPI(t, func(e *echo.Echo, _ *SignAPI) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/auth", nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
	})
}

func TestNotReady(t *testing.T) {
	withAPI(t, func(e *echo.Echo, _ *SignAPI) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/ready", nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
	})
}

func TestLogin(t *testing.T) {
	withAPI(t, func(e *echo.Echo, _ *SignAPI) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/auth/"+authenticator.Name(), nil)
		req.SetBasicAuth(authenticator.User, string(authenticator.Secret))
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "application/jwt", rec.Header().Get("Content-Type"))
		signedToken := rec.Body.String()
		token, err := jwt.ParseWithClaims(signedToken, &SignClaim{}, func(_ *jwt.Token) (any, error) {
			return signingKey, nil
		})
		if assert.NoError(t, err) {
			assert.True(t, token.Valid)
			claims, _ := token.Claims.(*SignClaim)
			assert.Equal(t, claims.AuthContext.GetSubjectName(), authenticator.User)
		}

		t.Run("TestMultiFactorAuth", func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/auth/"+authenticator.Name(), nil)
			req.SetBasicAuth(authenticator.User, string(authenticator.Secret))
			req.Header.Set("X-Auth", "Bearer "+signedToken)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusOK, rec.Code)
			assert.Equal(t, "application/jwt", rec.Header().Get("Content-Type"))
			signedToken = rec.Body.String()
			token, err := jwt.ParseWithClaims(signedToken, &SignClaim{}, func(_ *jwt.Token) (any, error) {
				return signingKey, nil
			})
			if assert.NoError(t, err) {
				assert.True(t, token.Valid)
				claims, _ := token.Claims.(*SignClaim)
				assert.NotNil(t, claims.AuthContext.GetParent())
			}
		})
	})
}

func TestLoginLongAuthContext(t *testing.T) {
	withAPI(t, func(e *echo.Echo, signapi *SignAPI) {
		actx := &auth.AuthContext{Status: auth.StatusCompleted}
		for i := 1; i <= MaxAuthContextChainLength; i++ {
			actx = &auth.AuthContext{Parent: actx, Status: auth.StatusCompleted}
		}
		token := signapi.makeToken(actx)
		ss, _ := token.SignedString(signapi.tkey)

		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/auth/"+authenticator.Name(), nil)
		req.SetBasicAuth(authenticator.User, string(authenticator.Secret))
		req.Header.Set("X-Auth", "Bearer "+ss)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		_, err := jwt.ParseWithClaims(rec.Body.String(), &SignClaim{}, func(_ *jwt.Token) (any, error) {
			return signingKey, nil
		})
		assert.Error(t, err, "we shouldn't have received a valid token")
	})
}

func TestAddCaKeyWithChallenge(t *testing.T) {
	withAPI(t, func(e *echo.Echo, signapi *SignAPI) {
		actx := fakeAuthContext
		actx.Status = auth.StatusCompleted
		token := signapi.makeToken(&actx)
		ss, _ := token.SignedString(signapi.tkey)

		t.Run("TestAddUnencrypted", func(t *testing.T) {
			buf := bytes.NewBuffer(testCaPrivatePem)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ca?init_challenge=true", buf)
			req.Header.Set("X-Auth", "Bearer "+ss)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusBadRequest, rec.Code)
			assert.False(t, signapi.signer.Ready())
		})

		t.Run("TestInitiateChallenge", func(t *testing.T) {
			parsedKey, _ := sshkeys.ParseEncryptedRawPrivateKey(testCaPrivatePem, nil)
			passphrase := util.RandBytes(64)
			encryptedKeyPem, _ := sshkeys.Marshal(parsedKey, &sshkeys.MarshalOptions{
				Passphrase: passphrase,
				Format:     sshkeys.FormatClassicPEM,
			})
			encryptedKeyOpenSSH, _ := sshkeys.Marshal(parsedKey, &sshkeys.MarshalOptions{
				Passphrase: passphrase,
				Format:     sshkeys.FormatOpenSSHv1,
			})
			type args struct {
				name string
				key  []byte
			}
			tests := []args{
				{"Pem", encryptedKeyPem},
				{"Openssh", encryptedKeyOpenSSH},
			}
			for _, testArgs := range tests {
				t.Run("RespondWith"+testArgs.name, func(t *testing.T) {
					rec := httptest.NewRecorder()
					req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ca?init_challenge=true", bytes.NewBuffer(testArgs.key))
					req.Header.Set("X-Auth", "Bearer "+ss)
					e.ServeHTTP(rec, req)
					if !assert.Equal(t, http.StatusAccepted, rec.Code) {
						return
					}
					_ = signapi.signer.RemoveAllKeys()
					req = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ca/response", rec.Body)
					req.Header.Set("X-Auth", "Bearer "+ss)
					req.SetBasicAuth("", string(passphrase))
					rec = httptest.NewRecorder()
					e.ServeHTTP(rec, req)
					assert.Equal(t, http.StatusOK, rec.Code)
					fmt.Println(rec.Body.String())
				})
			}
			t.Run("RespondWithGarbage", func(t *testing.T) {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ca/response", bytes.NewBufferString("not a challenge"))
				req.Header.Set("X-Auth", "Bearer "+ss)
				req.SetBasicAuth("", "passphrase")
				rec := httptest.NewRecorder()
				e.ServeHTTP(rec, req)
				assert.Equal(t, http.StatusBadRequest, rec.Code)
			})
			t.Run("RespondWitExpired", func(t *testing.T) {
				_ = signapi.signer.RemoveAllKeys()
				rec := httptest.NewRecorder()
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ca?init_challenge=true", bytes.NewBuffer(encryptedKeyOpenSSH))
				req.Header.Set("X-Auth", "Bearer "+ss)
				e.ServeHTTP(rec, req)
				if !assert.Equal(t, http.StatusAccepted, rec.Code) {
					return
				}
				time.Sleep(caChallengeLifetime)
				req = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ca/response", rec.Body)
				req.Header.Set("X-Auth", "Bearer "+ss)
				req.SetBasicAuth("", string(passphrase))
				rec = httptest.NewRecorder()
				e.ServeHTTP(rec, req)
				assert.Equal(t, http.StatusForbidden, rec.Code)
			})
		})
	})
}

func TestAddCaKeyRequiresCompletedAuth(t *testing.T) {
	withAPI(t, func(e *echo.Echo, signapi *SignAPI) {
		pending := &auth.AuthContext{Status: auth.StatusPending}
		ss, _ := signapi.makeToken(pending).SignedString(signapi.tkey)

		for _, path := range []string{"/v1/ca", "/v1/ca?init_challenge=true", "/v1/ca/response"} {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, bytes.NewBuffer(testCaPrivatePem))
			req.Header.Set("X-Auth", "Bearer "+ss)
			req.SetBasicAuth("", "passphrase")
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusBadRequest, rec.Code, path)
		}
		assert.False(t, signapi.signer.Ready(), "no key should have been added")
	})
}

func TestAddCaKeyRestrictedToAdmins(t *testing.T) {
	withAPI(t, func(e *echo.Echo, signapi *SignAPI) {
		require.Error(t, signapi.RestrictCAUpload([]string{"[unclosed"}))
		require.NoError(t, signapi.RestrictCAUpload([]string{"*ca-admins"}))

		token := func(principals ...string) string {
			ss, _ := signapi.makeToken(&auth.AuthContext{
				Status:     auth.StatusCompleted,
				Principals: principals,
			}).SignedString(signapi.tkey)
			return ss
		}
		upload := func(path, token string) int {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, bytes.NewBuffer(testCaPrivatePem))
			req.Header.Set("X-Auth", "Bearer "+token)
			req.SetBasicAuth("", "passphrase")
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			return rec.Code
		}

		// An unsafe principal must not grant the right either.
		for _, ss := range []string{token("devs"), token("devs", "x,ca-admins")} {
			for _, path := range []string{"/v1/ca", "/v1/ca?init_challenge=true", "/v1/ca/response"} {
				assert.Equal(t, http.StatusForbidden, upload(path, ss), path)
			}
		}
		assert.False(t, signapi.signer.Ready(), "no key should have been added")

		assert.Equal(t, http.StatusAccepted, upload("/v1/ca", token("devs", "ca-admins")))
		assert.True(t, signapi.signer.Ready())
	})
}

func TestSigning(t *testing.T) {
	withAPI(t, func(e *echo.Echo, signapi *SignAPI) {
		actx := fakeAuthContext
		actx.Status = auth.StatusCompleted
		token := signapi.makeToken(&actx)
		ss, _ := token.SignedString(signapi.tkey)

		buf := bytes.NewBuffer(testUserPublic)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/sign", buf)
		req.Header.Set("X-Auth", "Bearer "+ss)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)

		buf = bytes.NewBuffer(testCaPrivatePem)
		req = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ca", buf)
		req.Header.Set("X-Auth", "Bearer "+ss)
		rec = httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusAccepted, rec.Code)
		assert.Empty(t, rec.Body.String())

		t.Run("TestReady", func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/ready", nil)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusNoContent, rec.Code)
		})

		t.Run("TestGetKey", func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/ca", nil)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusOK, rec.Code)
			assert.NotEmpty(t, rec.Body.String())
		})

		t.Run("TestSignSha256", func(t *testing.T) {
			buf := bytes.NewBuffer(testUserPublic)
			u, _ := url.Parse("/v1/sign")
			q := u.Query()
			q.Set("signing_option", "rsa-sha2-256")
			u.RawQuery = q.Encode()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, u.String(), buf)
			req.Header.Set("X-Auth", "Bearer "+ss)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusOK, rec.Code)

			raw, _, _, _, err := ssh.ParseAuthorizedKey(rec.Body.Bytes())
			if assert.NoError(t, err) {
				cert, _ := raw.(*ssh.Certificate)
				assert.NotNil(t, cert)
				assert.Equal(t, "rsa-sha2-256", cert.Signature.Format)
			}
		})

		t.Run("TestSignSha512", func(t *testing.T) {
			buf := bytes.NewBuffer(testUserPublic)
			u, _ := url.Parse("/v1/sign")
			q := u.Query()
			q.Set("signing_option", "rsa-sha2-512")
			u.RawQuery = q.Encode()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, u.String(), buf)
			req.Header.Set("X-Auth", "Bearer "+ss)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusOK, rec.Code)

			raw, _, _, _, err := ssh.ParseAuthorizedKey(rec.Body.Bytes())
			if assert.NoError(t, err) {
				cert, _ := raw.(*ssh.Certificate)
				assert.NotNil(t, cert)
				assert.Equal(t, "rsa-sha2-512", cert.Signature.Format)
			}
		})

		t.Run("TestSignUnknownOption", func(t *testing.T) {
			buf := bytes.NewBuffer(testUserPublic)
			u, _ := url.Parse("/v1/sign")
			q := u.Query()
			q.Set("signing_option", "fake")
			u.RawQuery = q.Encode()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, u.String(), buf)
			req.Header.Set("X-Auth", "Bearer "+ss)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusBadRequest, rec.Code)
		})

		t.Run("TestSignCustomExpires", func(t *testing.T) {
			buf := bytes.NewBuffer(testUserPublic)
			exp := time.Now().Add(5 * time.Second)
			u, _ := url.Parse("/v1/sign")
			q := u.Query()
			q.Set("expires", exp.Format(time.RFC3339))
			u.RawQuery = q.Encode()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, u.String(), buf)
			req.Header.Set("X-Auth", "Bearer "+ss)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusOK, rec.Code)

			raw, _, _, _, err := ssh.ParseAuthorizedKey(rec.Body.Bytes())
			if assert.NoError(t, err) {
				cert, _ := raw.(*ssh.Certificate)
				assert.NotNil(t, cert)
				assert.Equal(t, util.CertTimestamp(exp), cert.ValidBefore)
			}
		})

		t.Run("TestSignBackdate", func(t *testing.T) {
			sign := func() *ssh.Certificate {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/sign", bytes.NewBuffer(testUserPublic))
				req.Header.Set("X-Auth", "Bearer "+ss)
				rec := httptest.NewRecorder()
				e.ServeHTTP(rec, req)
				require.Equal(t, http.StatusOK, rec.Code)
				raw, _, _, _, err := ssh.ParseAuthorizedKey(rec.Body.Bytes())
				require.NoError(t, err)
				cert, _ := raw.(*ssh.Certificate)
				require.NotNil(t, cert)
				return cert
			}
			now := time.Now()
			cert := sign()
			assert.InDelta(t, util.CertTimestamp(now), cert.ValidAfter, 2, "no back-dating by default")

			signapi.SetCertBackdate(time.Minute)
			t.Cleanup(func() { signapi.SetCertBackdate(0) })
			now = time.Now()
			cert = sign()
			assert.InDelta(t, util.CertTimestamp(now.Add(-time.Minute)), cert.ValidAfter, 2)
			assert.InDelta(t, util.CertTimestamp(now.Add(time.Hour)), cert.ValidBefore, 2, "the expiry does not move")
		})

		t.Run("TestSignPendingAuthContext", func(t *testing.T) {
			pendingActx := &auth.AuthContext{
				Parent: &auth.AuthContext{
					Status: auth.StatusPending,
				},
				Status: auth.StatusCompleted,
			}
			pendingToken := signapi.makeToken(pendingActx)
			pendingSignedString, _ := pendingToken.SignedString(signapi.tkey)

			u, _ := url.Parse("/v1/sign")
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, u.String(), nil)
			req.Header.Set("X-Auth", "Bearer "+pendingSignedString)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusBadRequest, rec.Code)
			_, _, _, _, err := ssh.ParseAuthorizedKey(rec.Body.Bytes())
			assert.Error(t, err, "we shouldn't have received a certificate")
		})

		t.Run("TestSignOverMaxLifetime", func(t *testing.T) {
			buf := bytes.NewBuffer(testUserPublic)
			exp := time.Now().Add(25 * time.Hour)
			u, _ := url.Parse("/v1/sign")
			q := u.Query()
			q.Set("expires", exp.Format(time.RFC3339))
			u.RawQuery = q.Encode()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, u.String(), buf)
			req.Header.Set("X-Auth", "Bearer "+ss)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusBadRequest, rec.Code)
		})

		t.Run("TestSignPrincipalFilterInclude", func(t *testing.T) {
			buf := bytes.NewBuffer(testUserPublic)
			u, _ := url.Parse("/v1/sign")
			q := u.Query()
			q.Set("include_principals", "fake2")
			u.RawQuery = q.Encode()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, u.String(), buf)
			req.Header.Set("X-Auth", "Bearer "+ss)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusOK, rec.Code)

			raw, _, _, _, err := ssh.ParseAuthorizedKey(rec.Body.Bytes())
			if assert.NoError(t, err) {
				cert, _ := raw.(*ssh.Certificate)
				assert.NotNil(t, cert)
				assert.Contains(t, cert.ValidPrincipals, "fake2")
				assert.NotContains(t, cert.ValidPrincipals, "fake1")
			}
		})

		t.Run("TestSignPrincipalFilterExclude", func(t *testing.T) {
			buf := bytes.NewBuffer(testUserPublic)
			u, _ := url.Parse("/v1/sign")
			q := u.Query()
			q.Set("exclude_principals", "fake2")
			u.RawQuery = q.Encode()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, u.String(), buf)
			req.Header.Set("X-Auth", "Bearer "+ss)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusOK, rec.Code)

			raw, _, _, _, err := ssh.ParseAuthorizedKey(rec.Body.Bytes())
			if assert.NoError(t, err) {
				cert, _ := raw.(*ssh.Certificate)
				assert.NotNil(t, cert)
				assert.Contains(t, cert.ValidPrincipals, "fake1")
				assert.NotContains(t, cert.ValidPrincipals, "fake2")
			}
		})

		t.Run("TestSignWithMaxPrincipalsPerCertificate", func(t *testing.T) {
			buf := bytes.NewBuffer(testUserPublic)
			u, _ := url.Parse("/v1/sign")
			q := u.Query()
			q.Set("max_principals_per_certificate", "42")
			u.RawQuery = q.Encode()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, u.String(), buf)
			req.Header.Set("X-Auth", "Bearer "+ss)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusOK, rec.Code)

			rawCerts := rec.Body.Bytes()
			remainingPrincipals := genNumPrincipals
			for len(rawCerts) > 0 {
				var (
					pubKey ssh.PublicKey
					err    error
				)
				pubKey, _, _, rawCerts, err = ssh.ParseAuthorizedKey(rawCerts)
				if assert.NoError(t, err) {
					cert, _ := pubKey.(*ssh.Certificate)
					assert.NotNil(t, cert)
					remainingPrincipals -= len(cert.ValidPrincipals)
				}
			}
			assert.Zero(t, remainingPrincipals)
		})

		t.Run("TestSignRefusesEmptyPrincipals", func(t *testing.T) {
			// A certificate without principals is valid for any user on hosts
			// that trust the CA via authorized_keys cert-authority without a
			// principals= option.
			buf := bytes.NewBuffer(testUserPublic)
			u, _ := url.Parse("/v1/sign")
			q := u.Query()
			q.Set("include_principals", "no-such-principal")
			u.RawQuery = q.Encode()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, u.String(), buf)
			req.Header.Set("X-Auth", "Bearer "+ss)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusForbidden, rec.Code)
			_, _, _, _, err := ssh.ParseAuthorizedKey(rec.Body.Bytes())
			assert.Error(t, err, "we shouldn't have received a certificate")
		})

		t.Run("TestSignRejectsCertificateAsKey", func(t *testing.T) {
			buf := bytes.NewBuffer(testUserPublic)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/sign", buf)
			req.Header.Set("X-Auth", "Bearer "+ss)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			if !assert.Equal(t, http.StatusOK, rec.Code) {
				return
			}
			req = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/sign", bytes.NewBuffer(rec.Body.Bytes()))
			req.Header.Set("X-Auth", "Bearer "+ss)
			rec = httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusBadRequest, rec.Code)
		})

		t.Run("TestSignWithHugeMaxPrincipalsPerCertificate", func(t *testing.T) {
			u, _ := url.Parse("/v1/sign")
			q := u.Query()
			q.Set("max_principals_per_certificate", "9223372036854775807")
			u.RawQuery = q.Encode()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, u.String(), bytes.NewBuffer(testUserPublic))
			req.Header.Set("X-Auth", "Bearer "+ss)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			if assert.Equal(t, http.StatusOK, rec.Code) {
				_, _, _, rest, err := ssh.ParseAuthorizedKey(rec.Body.Bytes())
				assert.NoError(t, err)
				assert.Empty(t, rest, "all principals in one certificate")
			}
		})

		t.Run("TestSignWithInvalidMaxPrincipalsPerCertificate", func(t *testing.T) {
			cases := []struct {
				name string
				val  string
			}{
				{
					name: "notAnInteger",
					val:  "invalid",
				},
				{
					name: "tooLow",
					val:  "1",
				},
				{
					name: "negative",
					val:  "-1",
				},
			}
			for _, tt := range cases {
				t.Run(tt.name, func(t *testing.T) {
					buf := bytes.NewBuffer(testUserPublic)
					u, _ := url.Parse("/v1/sign")
					q := u.Query()
					q.Set("max_principals_per_certificate", tt.val)
					u.RawQuery = q.Encode()
					req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, u.String(), buf)
					req.Header.Set("X-Auth", "Bearer "+ss)
					rec := httptest.NewRecorder()
					e.ServeHTTP(rec, req)
					assert.Equal(t, http.StatusBadRequest, rec.Code)
				})
			}
		})
	})
}

// Each request must get its own claims object. A shared one leaks maps
// (extensions, critical options) from earlier tokens into later ones and
// races between concurrent requests.
func TestJWTClaimsAreNotSharedBetweenRequests(t *testing.T) {
	key := []byte("testkey")
	sa := &SignAPI{tkey: key}
	e := echo.New()
	e.POST("/claims", func(c echo.Context) error {
		token, _ := c.Get("user").(*jwt.Token)
		claims, _ := token.Claims.(*SignClaim)
		return c.JSON(http.StatusOK, claims.AuthContext.GetExtensions())
	}, jwtAuth(key, false))

	call := func(actx *auth.AuthContext) map[string]string {
		ss, err := sa.makeToken(actx).SignedString(key)
		if !assert.NoError(t, err) {
			return nil
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/claims", nil)
		req.Header.Set("X-Auth", "Bearer "+ss)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
		var ext map[string]string
		assert.NoError(t, json.Unmarshal(rec.Body.Bytes(), &ext))
		return ext
	}

	privileged := call(&auth.AuthContext{
		Status:     auth.StatusCompleted,
		Extensions: map[string]string{"permit-port-forwarding": ""},
	})
	assert.Contains(t, privileged, "permit-port-forwarding")

	unprivileged := call(&auth.AuthContext{
		Status:     auth.StatusCompleted,
		Extensions: map[string]string{"permit-pty": ""},
	})
	assert.Equal(t, map[string]string{"permit-pty": ""}, unprivileged)
}

func TestSignDropsUnsafePrincipals(t *testing.T) {
	hook := logtest.NewLocal(Log.Logger)
	t.Cleanup(hook.Reset)
	withAPI(t, func(e *echo.Echo, signapi *SignAPI) {
		if !assert.NoError(t, signapi.signer.AddSigningKey(testCaPrivatePem, nil, "")) {
			return
		}
		sign := func(principals ...string) *httptest.ResponseRecorder {
			actx := &auth.AuthContext{Status: auth.StatusCompleted, Principals: principals}
			ss, _ := signapi.makeToken(actx).SignedString(signapi.tkey)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/sign", bytes.NewBuffer(testUserPublic))
			req.Header.Set("X-Auth", "Bearer "+ss)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			return rec
		}

		rec := sign("devs", "Sales, EMEA", "x\nadmins", "")
		if assert.Equal(t, http.StatusOK, rec.Code) {
			k, _, _, _, err := ssh.ParseAuthorizedKey(rec.Body.Bytes())
			require.NoError(t, err)
			assert.Equal(t, []string{"devs"}, k.(*ssh.Certificate).ValidPrincipals)
		}
		var warned bool
		for _, entry := range hook.AllEntries() {
			if entry.Level == logrus.WarnLevel && entry.Data["principal"] == "Sales, EMEA" {
				warned = true
			}
		}
		assert.True(t, warned, "expected a warning about the comma principal")

		rec = sign("a,b")
		assert.Equal(t, http.StatusForbidden, rec.Code, "no safe principals left")
		_, _, _, _, err := ssh.ParseAuthorizedKey(rec.Body.Bytes())
		assert.Error(t, err, "we shouldn't have received a certificate")
	})
}

func TestJWTOnlyHS256IsAccepted(t *testing.T) {
	key := []byte("testkey")
	e := echo.New()
	e.POST("/claims", func(c echo.Context) error { return c.NoContent(http.StatusOK) }, jwtAuth(key, false))

	claims := SignClaim{
		AuthContext: &auth.AuthContext{Status: auth.StatusCompleted},
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
	}
	expired := claims
	expired.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Minute))
	noExpiry := claims
	noExpiry.ExpiresAt = nil

	sign := func(method jwt.SigningMethod, c SignClaim, k any) string {
		ss, err := jwt.NewWithClaims(method, c).SignedString(k)
		require.NoError(t, err)
		return ss
	}
	for name, tc := range map[string]struct {
		token string
		code  int
	}{
		"hs256":     {sign(jwt.SigningMethodHS256, claims, key), http.StatusOK},
		"hs512":     {sign(jwt.SigningMethodHS512, claims, key), http.StatusUnauthorized},
		"none":      {sign(jwt.SigningMethodNone, claims, jwt.UnsafeAllowNoneSignatureType), http.StatusUnauthorized},
		"wrong key": {sign(jwt.SigningMethodHS256, claims, []byte("other")), http.StatusUnauthorized},
		"expired":   {sign(jwt.SigningMethodHS256, expired, key), http.StatusUnauthorized},
		"no expiry": {sign(jwt.SigningMethodHS256, noExpiry, key), http.StatusUnauthorized},
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/claims", nil)
		req.Header.Set("X-Auth", "Bearer "+tc.token)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		assert.Equal(t, tc.code, rec.Code, name)
	}
}

// Concurrent sign requests from different users must each get a certificate
// for their own identity. With a JWT claims object shared between requests,
// overlapping requests swapped principals between users or crashed the
// server with a concurrent map access.
func TestConcurrentSignRequestsKeepIdentities(t *testing.T) {
	withAPI(t, func(e *echo.Echo, sa *SignAPI) {
		require.NoError(t, sa.signer.AddSigningKey(testCaPrivatePem, nil, ""))

		type user struct {
			name, token, auditID string
			pub                  []byte
		}
		users := []*user{{name: "alice", auditID: "audit-alice"}, {name: "bob", auditID: "audit-bob"}}
		for _, u := range users {
			pub, _, err := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, err)
			sshPub, err := ssh.NewPublicKey(pub)
			require.NoError(t, err)
			u.pub = ssh.MarshalAuthorizedKey(sshPub)
			u.token, err = sa.makeToken(&auth.AuthContext{
				Status:      auth.StatusCompleted,
				SubjectName: u.name,
				Principals:  []string{u.name},
				Extensions:  map[string]string{"permit-" + u.name: ""},
				AuthMeta:    map[string]any{auth.MetaAuditID: u.auditID},
			}).SignedString(sa.tkey)
			require.NoError(t, err)
		}

		sign := func(u *user) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/sign", bytes.NewBuffer(u.pub))
			req.Header.Set("X-Auth", "Bearer "+u.token)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			if !assert.Equal(t, http.StatusOK, rec.Code) {
				return
			}
			k, _, _, _, err := ssh.ParseAuthorizedKey(rec.Body.Bytes())
			if !assert.NoError(t, err) {
				return
			}
			cert := k.(*ssh.Certificate)
			assert.Equal(t, []string{u.name}, cert.ValidPrincipals)
			assert.Equal(t, map[string]string{"permit-" + u.name: ""}, cert.Extensions)
			assert.Contains(t, cert.KeyId, `subject="`+u.name+`"`)
			assert.Contains(t, cert.KeyId, `audit_id="`+u.auditID+`"`)
		}

		var wg sync.WaitGroup
		for range 100 {
			for _, u := range users {
				wg.Go(func() { sign(u) })
			}
			wg.Wait() // pairs of overlapping requests
		}
		for range 100 {
			for _, u := range users {
				wg.Go(func() { sign(u) })
			}
		}
		wg.Wait() // and a burst
	})
}

// TestSigningRefusesWeakUserKeys covers the key policy at sign time: DSA and
// small RSA keys are refused, everything else is certified.
func TestSigningRefusesWeakUserKeys(t *testing.T) {
	withAPI(t, func(e *echo.Echo, sa *SignAPI) {
		require.NoError(t, sa.signer.AddSigningKey(testCaPrivatePem, nil, ""))
		token := completedToken(t, sa)

		for _, tc := range []struct {
			name string
			key  []byte
			code int
			msg  string
		}{
			{name: "dsa", key: userKey(t, mustDSAKey(t)), code: http.StatusBadRequest, msg: "not accepted"},
			{name: "rsa 1024", key: userKey(t, mustRSAKey(t, 1024)), code: http.StatusBadRequest, msg: "too small"},
			{name: "rsa 2048", key: testUserPublic, code: http.StatusOK},
			{name: "rsa 3072", key: userKey(t, mustRSAKey(t, 3072)), code: http.StatusOK},
			{name: "ed25519", key: userKey(t, mustEd25519Key(t)), code: http.StatusOK},
			{name: "ecdsa p256", key: userKey(t, mustECDSAKey(t, elliptic.P256())), code: http.StatusOK},
			{name: "ecdsa p384", key: userKey(t, mustECDSAKey(t, elliptic.P384())), code: http.StatusOK},
			{name: "ecdsa p521", key: userKey(t, mustECDSAKey(t, elliptic.P521())), code: http.StatusOK},
			{name: "sk-ed25519", key: skEd25519UserKey(), code: http.StatusOK},
			{name: "sk-ecdsa p256", key: skECDSAUserKey(t), code: http.StatusOK},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rec := doSign(t, e, token, tc.key, nil)
				assert.Equal(t, tc.code, rec.Code, rec.Body.String())
				if tc.msg != "" {
					assert.Contains(t, rec.Body.String(), tc.msg)
				}
			})
		}
	})
}

// TestSigningAllowedKeyTypes checks that allowedKeyTypes narrows the accepted
// set but cannot re-enable a key type that is denied in code.
func TestSigningAllowedKeyTypes(t *testing.T) {
	withAPIPolicy(t, Policy{AllowedKeyTypes: []string{ssh.KeyAlgoED25519}}, func(e *echo.Echo, sa *SignAPI) {
		require.NoError(t, sa.signer.AddSigningKey(testCaPrivatePem, nil, ""))
		token := completedToken(t, sa)

		rec := doSign(t, e, token, userKey(t, mustEd25519Key(t)), nil)
		assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

		rec = doSign(t, e, token, testUserPublic, nil)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "not allowed")
	})
}

func TestSigningDenyListCannotBeOverridden(t *testing.T) {
	withAPIPolicy(t, Policy{AllowedKeyTypes: []string{util.InsecureKeyTypeDSA, ssh.KeyAlgoRSA}}, func(e *echo.Echo, sa *SignAPI) {
		require.NoError(t, sa.signer.AddSigningKey(testCaPrivatePem, nil, ""))
		token := completedToken(t, sa)

		rec := doSign(t, e, token, userKey(t, mustDSAKey(t)), nil)
		assert.Equal(t, http.StatusBadRequest, rec.Code)

		rec = doSign(t, e, token, userKey(t, mustRSAKey(t, 1024)), nil)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})
}

// TestSigningSHAGate covers the SHA-1 certificate signature policy.
func TestSigningSHAGate(t *testing.T) {
	withAPI(t, func(e *echo.Echo, sa *SignAPI) {
		require.NoError(t, sa.signer.AddSigningKey(testCaPrivatePem, nil, ""))
		token := completedToken(t, sa)

		rec := doSign(t, e, token, testUserPublic, nil)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, util.DefaultRSAKeyAlgorithm, parseCert(t, rec).Signature.Format,
			"the default option must not sign with SHA-1")

		rec = doSign(t, e, token, testUserPublic, map[string]string{"signing_option": "ssh-rsa"})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "SHA-1")

		rec = doSign(t, e, token, testUserPublic, map[string]string{"signing_option": "rsa-sha2-512"})
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, ssh.KeyAlgoRSASHA512, parseCert(t, rec).Signature.Format)

		rec = doSign(t, e, token, testUserPublic, map[string]string{"signing_option": "bogus"})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})

	withAPIPolicy(t, Policy{AllowSHA1Signatures: true}, func(e *echo.Echo, sa *SignAPI) {
		require.NoError(t, sa.signer.AddSigningKey(testCaPrivatePem, nil, ""))
		token := completedToken(t, sa)

		rec := doSign(t, e, token, testUserPublic, map[string]string{"signing_option": "ssh-rsa"})
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, ssh.KeyAlgoRSA, parseCert(t, rec).Signature.Format)
	})
}

// TestSigningWithECDSACA covers an ECDSA CA key: the signing option does not
// apply, the certificate carries the CA's own algorithm, and the format matches
// what the client expects for cert discovery and cleanup.
func TestSigningWithECDSACA(t *testing.T) {
	caPEM, caPub := ecdsaCAPEM(t)
	withAPI(t, func(e *echo.Echo, sa *SignAPI) {
		require.NoError(t, sa.signer.AddSigningKey(caPEM, nil, ""))
		token := completedToken(t, sa)

		for _, opt := range []string{"", "rsa-sha2-256", "rsa-sha2-512"} {
			t.Run("option_"+opt, func(t *testing.T) {
				rec := doSign(t, e, token, testUserPublic, map[string]string{"signing_option": opt})
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				cert := parseCert(t, rec)
				assert.Equal(t, ssh.KeyAlgoECDSA384, cert.Signature.Format)
				assert.Equal(t, caPub.Type(), cert.SignatureKey.Type())
				assert.NoError(t, (&ssh.CertChecker{SupportedCriticalOptions: []string{"test"}}).CheckCert(cert.ValidPrincipals[0], cert))
				assert.Equal(t, cert.Signature.Format, util.SignatureFormatFromSigningOptionAndCA(opt, caPub))
			})
		}
	})
}

func TestSigningAlgorithm(t *testing.T) {
	caSigner, err := ssh.ParsePrivateKey(testCaPrivatePem)
	require.NoError(t, err)
	rsaCA := caSigner.PublicKey()
	ecCA := mustPublicKey(t, mustECDSAKey(t, elliptic.P384()))
	edCA := mustPublicKey(t, mustEd25519Key(t))

	for _, tc := range []struct {
		name string
		opt  string
		ca   ssh.PublicKey
		want string
		ok   bool
	}{
		{name: "rsa default", ca: rsaCA, want: util.DefaultRSAKeyAlgorithm, ok: true},
		{name: "rsa sha1 refused", opt: ssh.KeyAlgoRSA, ca: rsaCA, ok: false},
		{name: "rsa sha512", opt: ssh.KeyAlgoRSASHA512, ca: rsaCA, want: ssh.KeyAlgoRSASHA512, ok: true},
		{name: "invalid option", opt: "bogus", ca: rsaCA, ok: false},
		{name: "ecdsa default", ca: ecCA, want: "", ok: true},
		{name: "ecdsa ignores option", opt: ssh.KeyAlgoRSASHA512, ca: ecCA, want: "", ok: true},
		{name: "ed25519 default", ca: edCA, want: "", ok: true},
		{name: "ed25519 ignores option", opt: ssh.KeyAlgoRSA, ca: edCA, want: "", ok: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := signingAlgorithm(Log, tc.opt, tc.ca, false)
			if !tc.ok {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func completedToken(t *testing.T, sa *SignAPI) string {
	t.Helper()
	actx := fakeAuthContext
	actx.Status = auth.StatusCompleted
	token, err := sa.makeToken(&actx).SignedString(sa.tkey)
	require.NoError(t, err)
	return token
}

func doSign(t *testing.T, e *echo.Echo, token string, pub []byte, query map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	u, err := url.Parse("/v1/sign")
	require.NoError(t, err)
	q := u.Query()
	for k, v := range query {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, u.String(), bytes.NewBuffer(pub))
	req.Header.Set("X-Auth", "Bearer "+token)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func parseCert(t *testing.T, rec *httptest.ResponseRecorder) *ssh.Certificate {
	t.Helper()
	raw, _, _, _, err := ssh.ParseAuthorizedKey(rec.Body.Bytes())
	require.NoError(t, err)
	cert, ok := raw.(*ssh.Certificate)
	require.True(t, ok, "expected a certificate")
	return cert
}

// uncompressedPoint returns the SEC 1 uncompressed encoding of an ECDSA public
// key, as used in sk-ecdsa key blobs.
func uncompressedPoint(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	ecdhKey, err := key.ECDH()
	require.NoError(t, err)
	return ecdhKey.PublicKey().Bytes()
}

// skEd25519UserKey and skECDSAUserKey build authorized_keys lines for
// hardware-backed keys. The key material is synthetic but parses and is
// certified like a real one, which exercises the accepted FIDO key types.
func skEd25519UserKey() []byte {
	blob := ssh.Marshal(struct {
		Name        string
		Key         []byte
		Application string
	}{
		Name:        "sk-ssh-ed25519@openssh.com",
		Key:         bytes.Repeat([]byte{7}, 32),
		Application: "ssh:",
	})
	return []byte("sk-ssh-ed25519@openssh.com " + base64.StdEncoding.EncodeToString(blob) + " sk\n")
}

func skECDSAUserKey(t *testing.T) []byte {
	t.Helper()
	key := mustECDSAKey(t, elliptic.P256())
	blob := ssh.Marshal(struct {
		Name        string
		Curve       string
		Key         []byte
		Application string
	}{
		Name:        "sk-ecdsa-sha2-nistp256@openssh.com",
		Curve:       "nistp256",
		Key:         uncompressedPoint(t, key),
		Application: "ssh:",
	})
	return []byte("sk-ecdsa-sha2-nistp256@openssh.com " + base64.StdEncoding.EncodeToString(blob) + " sk\n")
}

func userKey(t *testing.T, priv any) []byte {
	t.Helper()
	return ssh.MarshalAuthorizedKey(mustPublicKey(t, priv))
}

func mustPublicKey(t *testing.T, priv any) ssh.PublicKey {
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

func ecdsaCAPEM(t *testing.T) ([]byte, ssh.PublicKey) {
	t.Helper()
	key := mustECDSAKey(t, elliptic.P384())
	block, err := ssh.MarshalPrivateKey(key, "")
	require.NoError(t, err)
	pub := mustPublicKey(t, key)
	return pem.EncodeToMemory(block), pub
}

// TestSigningUnsupportedKeyTypeMessage makes the error for key types this build
// cannot parse, such as post-quantum ones, name the type instead of only
// reporting a parse failure.
func TestSigningUnsupportedKeyTypeMessage(t *testing.T) {
	withAPI(t, func(e *echo.Echo, sa *SignAPI) {
		token := completedToken(t, sa)
		rec := doSign(t, e, token, []byte("ssh-mldsa44-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl comment\n"), nil)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "ssh-mldsa44-ed25519")
	})
}

func TestWarnAllowedKeyTypes(t *testing.T) {
	hook := logtest.NewLocal(Log.Logger)
	t.Cleanup(hook.Reset)

	warnAllowedKeyTypes([]string{"rsa", "ecdsa-sha2-nistp384", ssh.KeyAlgoRSASHA512, "rsa-sha2-256"})
	var entries []string
	for _, e := range hook.AllEntries() {
		if v, ok := e.Data["entry"]; ok {
			entries = append(entries, v.(string))
		}
	}
	assert.ElementsMatch(t, []string{"rsa", ssh.KeyAlgoRSASHA512, "rsa-sha2-256"}, entries,
		"only entries that are not key type names warn")
}
