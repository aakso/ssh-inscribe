package keysigner

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ScaleFT/sshkeys"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/aakso/ssh-inscribe/internal/logging"
	"github.com/aakso/ssh-inscribe/internal/util"
)

var (
	testCaPublic       = []byte(`ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDJrN8GEW7E0zsAUQN5xeaDSxo1KEUuIw4yMgLqeBKtyU80UCkJBhXF9K2boukTCUSkZinJOmCQBmDQxaMOT/k52NSMCQzGqzjBeiMxdflR75cgoAFgDL8fzkWfFWP6P/psVC/AeIwiPHHk4Kv4DYuDKgreB+8kMK8nHezoo6q4nxSaRO1zWa4kq17ce7ioMIrbZw0ALIB0rfM9+nahAGFbGrZxcUjtqAM7VGZWrVup9ALpDhnflmkyYTAKBVSGVnvQehqFXuK1xpaQ3avZHl085O2/wi4M8jeDpPpawXyoGr/UzCj+OWBsbIYh04MUqbrLWDWzJsE653VGGebo7jZd test-ca`)
	testCaPublicParsed ssh.PublicKey
	testCaPrivatePem   = []byte(`-----BEGIN RSA PRIVATE KEY-----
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
	// testCaPublicInvalid     = []byte(`ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC4zuD51v17rZ+ZnNPNjSdfrHHg8rnhYts1wJqvMB/LKj817neJ5ONyulat19XmHUSJYC6X+Jw7imK54VmB4eLfJlpXIJjHX+uk18QxXOsDXvI6kK5aMM1huzc1BQequFD5WiN1KW20HHtzhW1XJayb5PUvp1+B6Bc/NeH/Anx3MjRQx/zMqCRczdLGB/hm/R5GTmGnR16sCb7IRfSg3silDe07a3KQE+PxbR9I8DezwQ5wM2tTZgq3fPjWzVcN+aTj4RjpU5BEEVGsMlZqlpsC9pYP89zi6xxq9zTeRO3aVt0uPvTQIPdS3fe97Y5rPx96RxeSLD4tPauz3CpOxze7 invalid`)
	testCaPrivatePemInvalid = []byte(`-----BEGIN RSA PRIVATE KEY-----
MIIEpQIBAAKCAQEAuM7g+db9e62fmZzTzY0nX6xx4PK54WLbNcCarzAfyyo/Ne53
ieTjcrpWrdfV5h1EiWAul/icO4piueFZgeHi3yZaVyCYx1/rpNfEMVzrA17yOpCu
WjDNYbs3NQUHqrhQ+VojdSlttBx7c4VtVyWsm+T1L6dfgegXPzXh/wJ8dzI0UMf8
zKgkXM3Sxgf4Zv0eRk5hp0derAm+yEX0oN7IpQ3tO2tykBPj8W0fSPA3s8EOcDNr
U2YKt3z41s1XDfmk4+EY6VOQRBFRrDJWapabAvaWD/Pc4uscavc03kTt2lbdLj70
0CD3Ut33ve2Oaz8fekcXkiw+LT2rs9wqTsc3uwIDAQABAoIBAQCxa4MWt+xQgQXY
znOUQbAMLJyDTeNf2q0CdK7MAxJy1FMs7ov6aTBmoze126DxMyXqENmKclVi398Z
/psUkwxgGQzf2l5yAcdTUQV8Mm04pj08Nkv8MB/sdHRyxSpwHlU2ne+ueiBkqndm
FzE6WePVIkC1CCUrrOoseAlH7VYagwg3JfU9R868+on8m42Lg7f/MSmN9coX6wWq
Yno9B25PP1i05YrHQ3fYWuxdoV+VmgBzHgoWTNxXc51bzTK04qUuBYXuE87+U8Ug
IvWmfva0al/zcolaMV3p0VIecmKSsXrRUXwhxd0+VDjU9vGJp0BwAznp2iQ3j9Cn
2Ecg+crxAoGBAOuhFsg3a5t4e5dD3PfVPIaX8Ww5S//OyNmtpL7HSquQYnus9zhi
7OquPfR/nd8MIFBUCeeW4vMD3GFEJ79olH+fEzSvnL0ptmpXzEz5iLPahHJuI8rk
YCZo0CM64vGZ81SqITy0XjzcisNIoI2v0LX+8BCzapmRiKcH8Tn1VQTZAoGBAMjJ
BjCghv+svVQwhSrZOHu1RoQVRXnyn2VOzuBqBjDNxGwl4SGkWSiRULdJJEQDe+MB
gU+8LLEkEfrFD826msbgdqfPBZKp+nlba8uQkbNOm3gXCNC5DlwtMjB4Bu6327V1
Fq2gQ0q127baGnxrNOLf/AC50bPVyB3Wuv/vpvSzAoGBALRj3ion65TZ11yF0txV
foHYPzbIYruTlsa3nmGD91GDNzJRx+5+JbzA6qONM9K32OFGhVKsfFDpysUYRYnP
Saiuoyh5rXhQP9wIHVtsylBO4Yktcu94iXe+VGI0SdwHLXfKy6lKuL7FZOJ+bpQq
XpGGfEl84gZxmXmupenmPVF5AoGANoV/zMyKW/sIHkheoNgDYnRDBbLQ/uBHMDdK
Ld4ceDwnzkYq7/u0yjNLe7m8w0s+5NGPz5sFd8SXrUS9mdvGE6L4FXE9zimh/jo4
9zn2ln4N8Xovxp25rIYJTugI2eHLI2b8FYGjRDJFy01GS+rAnaq8v2W17+NpR9D7
TmxBJckCgYEAus5MAa+iHtX1o1QIfXtjTPqTog9H6uVKc1kFrTS6PRQbQBiFO/MI
lg08jQ8z4TIRwkCmcmw6C/WnW2UShkGIU75umZadDtSsof06MtBEOgIXmgx7xKTb
mU5fO7aSgagjS0fJXWqa2w8oYFTG1dGDg+H0tHvYyH7dTPtEfhM8FV8=
-----END RSA PRIVATE KEY-----`)
	testUserPublic       = []byte(`ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC32gyZOLC0RHDntCk+0T5pDNYYytfmP/Jzx+tpqNGEuCWnOV9PwBLdRPT2SNIzCq1GBQWYg63GZ4qWbuvSBvo904Y69q0RWugbcNjpclzkJGT0Bl50l/ppeuJ8wLVFnguCH92E2ja/8tiIPtetKGmFDdSTETIRshGUE6PnuPy2/1BL1ES55XfOGLcvzf/yDi+JeuwQqWi8YMxAIm8ug0yn4GPBPK/MNpnMG3AQmwmviQT6nC6Ky/B9VJk2418v++lAgKRXwyqUeaHd2jAj+5lQ72zc3mZjwFnwTZJWySaGtqxQea9l1wYOhZOEyV4+KOgfLoZ3ps+vmMLGSxmnGmAj user`)
	testCaPrivate        any
	testCaPrivateInvalid any
	certValidBefore      = uint64(time.Date(2050, 1, 1, 0, 0, 0, 0, time.UTC).Unix())

	socketPathSmartCard = path.Join(os.TempDir(), "keysignertestsmartcard")
	smartCardID         = os.Getenv("TEST_SMARTCARD_ID")
	smartCardPin        = os.Getenv("TEST_SMARTCARD_PIN")
	benchSmartCard      = os.Getenv("TEST_SMARTCARD_BENCH")
	smartCardSrv        *KeySignerService
)

func wait(fn func() bool) bool {
	timeout := time.After(15 * time.Second)
	for {
		select {
		case <-timeout:
			return false
		default:
		}
		if fn() {
			return true
		}
	}
}

func addKey(srv *KeySignerService, key any) {
	err := srv.client.Add(agent.AddedKey{
		PrivateKey: key,
		Comment:    "test ca",
	})
	if err != nil {
		panic(err)
	}
}

func testCert() *ssh.Certificate {
	userKey, _, _, _, err := ssh.ParseAuthorizedKey(testUserPublic)
	if err != nil {
		panic(err)
	}
	return &ssh.Certificate{
		Key:             userKey,
		CertType:        ssh.UserCert,
		KeyId:           "test",
		ValidPrincipals: []string{"testprincipal"},
		ValidBefore:     certValidBefore,
		Permissions: ssh.Permissions{
			CriticalOptions: map[string]string{},
			Extensions: map[string]string{
				"permit-X11-forwarding":   "",
				"permit-agent-forwarding": "",
				"permit-port-forwarding":  "",
				"permit-pty":              "",
				"permit-user-rc":          "",
			},
		},
	}
}

func checkCert(cert *ssh.Certificate) error {
	cc := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return bytes.Equal(auth.Marshal(), testCaPublicParsed.Marshal())
		},
	}
	return cc.CheckCert("testprincipal", cert)
}

func setup() {
	fmt.Println("Setup")
	var err error
	testCaPrivate, err = ssh.ParseRawPrivateKey(testCaPrivatePem)
	if err != nil {
		panic(err)
	}
	testCaPrivateInvalid, err = ssh.ParseRawPrivateKey(testCaPrivatePemInvalid)
	if err != nil {
		panic(err)
	}
	testCaPublicParsed, _, _, _, err = ssh.ParseAuthorizedKey(testCaPublic)
	if err != nil {
		panic(err)
	}
	if benchSmartCard != "" && smartCardID != "" && smartCardPin != "" {
		smartCardSrv = New(socketPathSmartCard, "")
		if !wait(smartCardSrv.AgentPing) {
			panic("agent doesn't respond")
		}
		err = smartCardSrv.AddSmartcard(smartCardID, smartCardPin)
		if err != nil {
			panic(err)
		}
		if !wait(smartCardSrv.Ready) {
			panic("agent should be ready for signing, maybe no key on the smartcard?")
		}
	}
}

func teardown() {
	fmt.Println("Teardown")
	if smartCardSrv != nil {
		if err := smartCardSrv.RemoveSmartcard(smartCardID); err != nil {
			fmt.Printf("remove smart card: %v\n", err)
		}
		smartCardSrv.Close()
		smartCardSrv.KillAgent()
	}
}

func TestMain(m *testing.M) {
	setup()
	logging.SetLevel(logrus.DebugLevel)
	r := m.Run()
	teardown()
	os.Exit(r)
}

// testSocket returns an agent socket path private to the test.
func testSocket(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "agent.sock")
}

func TestService(t *testing.T) {
	srv := New(testSocket(t), ssh.FingerprintSHA256(testCaPublicParsed))
	defer srv.KillAgent()
	defer srv.Close()
	assert.True(t, wait(srv.AgentPing), "agent should respond")
}

func TestExistingAgent(t *testing.T) {
	sock := testSocket(t)
	srv1 := New(sock, ssh.FingerprintSHA256(testCaPublicParsed))
	defer srv1.KillAgent()
	wait(srv1.AgentPing)
	srv1.Close()
	// Start new service with agent already listening
	srv2 := New(sock, ssh.FingerprintSHA256(testCaPublicParsed))
	defer srv2.Close()
	assert.True(t, wait(srv2.AgentPing), "agent should respond")
}

func TestAddSigningKey(t *testing.T) {
	srv := New(testSocket(t), ssh.FingerprintSHA256(testCaPublicParsed))
	defer srv.KillAgent()
	defer srv.Close()

	assert.True(t, wait(srv.AgentPing))
	assert.NoError(t, srv.AddSigningKey(testCaPrivatePem, nil, "test-ca"))
	assert.Error(t, srv.AddSigningKey(testCaPrivatePem, nil, "test-ca"))
}

func TestAddEncryptedSigningKey(t *testing.T) {
	srv := New(testSocket(t), ssh.FingerprintSHA256(testCaPublicParsed))
	defer srv.KillAgent()
	defer srv.Close()

	passphrase := util.RandBytes(64)
	encryptedKey, err := sshkeys.Marshal(testCaPrivate, &sshkeys.MarshalOptions{
		Passphrase: passphrase,
		Format:     sshkeys.FormatOpenSSHv1,
	})
	if !assert.NoError(t, err) {
		return
	}
	assert.True(t, wait(srv.AgentPing))
	assert.NoError(t, srv.AddSigningKey(encryptedKey, passphrase, "test-ca"))
	assert.Error(t, srv.AddSigningKey(encryptedKey, passphrase, "test-ca"))
}

func TestAddInvalidSigningKey(t *testing.T) {
	srv := New(testSocket(t), ssh.FingerprintSHA256(testCaPublicParsed))
	defer srv.KillAgent()
	defer srv.Close()

	assert.True(t, wait(srv.AgentPing))
	assert.Error(t, srv.AddSigningKey(testCaPrivatePemInvalid, nil, "test-ca"))
}

func TestExternallyDiscoverAddedKey(t *testing.T) {
	srv := New(testSocket(t), ssh.FingerprintSHA256(testCaPublicParsed))
	defer srv.KillAgent()
	defer srv.Close()

	assert.True(t, wait(srv.AgentPing))
	addKey(srv, testCaPrivate)
	assert.True(t, wait(srv.Ready))
}

func TestExternallyDiscoverInvalidAddedKey(t *testing.T) {
	srv := New(testSocket(t), ssh.FingerprintSHA256(testCaPublicParsed))
	defer srv.KillAgent()
	defer srv.Close()

	assert.True(t, wait(srv.AgentPing))
	addKey(srv, testCaPrivateInvalid)
	assert.False(t, wait(srv.Ready))
}

func TestSign(t *testing.T) {
	srv := New(testSocket(t), ssh.FingerprintSHA256(testCaPublicParsed))
	defer srv.KillAgent()
	defer srv.Close()

	type algoPair struct {
		algo         string
		expectFormat string
	}
	testAlgos := []algoPair{
		{algo: "", expectFormat: "ssh-rsa"},
		{algo: ssh.KeyAlgoRSA, expectFormat: "ssh-rsa"},
		{algo: ssh.KeyAlgoRSASHA256, expectFormat: "rsa-sha2-256"},
		{algo: ssh.KeyAlgoRSASHA512, expectFormat: "rsa-sha2-512"},
	}

	assert.True(t, wait(srv.AgentPing))
	if assert.NoError(t, srv.AddSigningKey(testCaPrivatePem, nil, "test-ca")) {
		if assert.True(t, srv.Ready(), "service should be ready") {
			for _, params := range testAlgos {
				t.Run(fmt.Sprintf("request_%q_expect_%q", params.algo, params.expectFormat), func(t *testing.T) {
					userCert := testCert()
					assert.NoError(t, srv.SignCertificate(userCert, params.algo), "signing should work")
					assert.NoError(t, checkCert(userCert))
					t.Log("certificate:", string(ssh.MarshalAuthorizedKey(userCert)))
					assert.Equal(t, params.expectFormat, userCert.Signature.Format)
				})
			}
		}
	}
}

func TestGetPublicKey(t *testing.T) {
	srv := New(testSocket(t), ssh.FingerprintSHA256(testCaPublicParsed))
	defer srv.KillAgent()
	defer srv.Close()

	_, err := srv.GetPublicKey()
	assert.Error(t, err)
	assert.True(t, wait(srv.AgentPing))
	addKey(srv, testCaPrivate)
	assert.True(t, wait(srv.Ready))
	key, err := srv.GetPublicKey()
	if assert.NoError(t, err) {
		assert.NotNil(t, key)
	}
}

// This test assumes there is usable key on the smartcard
func TestAddSmartCard(t *testing.T) {
	if smartCardID == "" || smartCardPin == "" {
		t.Skip("No TEST_SMARTCARD_ID or TEST_SMARTCARD_PIN set")
	}
	srv := New(testSocket(t), "")
	defer srv.KillAgent()
	defer srv.Close()

	assert.True(t, wait(srv.AgentPing))
	err := srv.AddSmartcard(smartCardID, smartCardPin)
	if assert.NoError(t, err) {
		assert.True(t, wait(srv.Ready))
		assert.True(t, len(srv.knownSmartCardKeys) > 0)
	}
	err = srv.RemoveSmartcard(smartCardID)
	assert.NoError(t, err)
	assert.True(t, len(srv.knownSmartCardKeys) == 0)
}

// This test assumes there is usable key on the smartcard
func TestSmartCardSessionRecovery(t *testing.T) {
	if smartCardID == "" || smartCardPin == "" {
		t.Skip("No TEST_SMARTCARD_ID or TEST_SMARTCARD_PIN set")
	}
	srv := New(testSocket(t), "")
	defer srv.KillAgent()
	defer srv.Close()
	assert.True(t, wait(srv.AgentPing))

	err := srv.AddSmartcard(smartCardID, smartCardPin)
	if assert.NoError(t, err) {
		assert.True(t, wait(srv.Ready))
		assert.True(t, len(srv.knownSmartCardKeys) > 0)
	}

	// Simulate failure
	srv.pkcs11SessionLost = true

	userCert := testCert()
	if assert.Error(t, srv.SignCertificate(userCert, ""), "signing should fail") {
		// Wait until recovery has kicked in
		if assert.True(t, wait(srv.Ready)) {
			assert.NoError(t, srv.SignCertificate(userCert, ""), "signing should now work")
		}
	}
}

func TestSigningTest(t *testing.T) {
	srv := New(testSocket(t), ssh.FingerprintSHA256(testCaPublicParsed))
	defer srv.KillAgent()
	defer srv.Close()

	assert.True(t, wait(srv.AgentPing))
	addKey(srv, testCaPrivate)
	assert.True(t, wait(srv.Ready))
	if assert.NoError(t, srv.client.RemoveAll()) {
		assert.True(t, wait(func() bool {
			return !srv.Ready()
		}))
	}
}

// This test assumes there is usable key on the smartcard
func BenchmarkSmartCard(b *testing.B) {
	if smartCardSrv == nil {
		b.Skip("No TEST_SMARTCARD_BENCH and TEST_SMARTCARD_ID and TEST_SMARTCARD_PIN set")
	}
	pubkey, err := smartCardSrv.GetPublicKey()
	if assert.NoError(b, err, "we should have public key on the smartcard") {
		testCaPublicParsed = pubkey

		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				userCert := testCert()
				assert.NoError(b, smartCardSrv.SignCertificate(userCert, ""), "signing should work")
			}
		})
	}
}

type fakePubKey struct{ typ string }

func (f fakePubKey) Type() string                            { return f.typ }
func (f fakePubKey) Marshal() []byte                         { return nil }
func (f fakePubKey) Verify(_ []byte, _ *ssh.Signature) error { return nil }

func TestCheckSigningKey(t *testing.T) {
	assert.Error(t, checkSigningKey(fakePubKey{typ: util.InsecureKeyTypeDSA}), "DSA CA keys are refused")
	assert.Error(t, checkSigningKey(mustPublicKey(t, mustRSAKey(t, 1024))), "small RSA CA keys are refused")
	assert.NoError(t, checkSigningKey(mustPublicKey(t, mustRSAKey(t, 2048))), "RSA 2048 only warns")
	assert.NoError(t, checkSigningKey(mustPublicKey(t, mustRSAKey(t, 3072))))
	assert.NoError(t, checkSigningKey(mustPublicKey(t, mustECDSAKey(t, elliptic.P384()))))
	assert.NoError(t, checkSigningKey(mustPublicKey(t, mustEd25519Key(t))))
}

func mustPublicKey(t *testing.T, priv any) ssh.PublicKey {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)
	return signer.PublicKey()
}

func mustRSAKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)
	return key
}

func mustECDSAKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	return key
}

func mustEd25519Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return key
}

// listAgent returns a fixed key list; only List is used by key discovery.
type listAgent struct {
	agent.Agent
	keys []*agent.Key
}

func (l *listAgent) List() ([]*agent.Key, error) { return l.keys, nil }

func TestDiscoverSigningKeyWarnsOnSmallRSA(t *testing.T) {
	for _, tc := range []struct {
		bits int
		warn bool
	}{
		{bits: 2048, warn: true},
		{bits: 3072, warn: false},
	} {
		log, hook := logtest.NewNullLogger()
		pub := mustPublicKey(t, mustRSAKey(t, tc.bits))
		ks := &KeySignerService{
			log:    logrus.NewEntry(log),
			client: &listAgent{keys: []*agent.Key{{Format: pub.Type(), Blob: pub.Marshal()}}},
		}
		require.True(t, ks.discoverSigningKey())

		var warned bool
		for _, e := range hook.AllEntries() {
			if e.Level == logrus.WarnLevel && strings.Contains(e.Message, "small RSA key") {
				warned = true
			}
		}
		assert.Equal(t, tc.warn, warned, "warning for a %d bit RSA key", tc.bits)
	}
}

func TestDiscoverSigningKeyRefusesWeakOrUnsupported(t *testing.T) {
	edKey := mustPublicKey(t, mustEd25519Key(t))
	weakRSA := mustPublicKey(t, mustRSAKey(t, 1024))
	dsaBlob := ssh.Marshal(struct {
		Type string
		Body []byte
	}{Type: util.InsecureKeyTypeDSA, Body: []byte{1, 2, 3}})

	for _, tc := range []struct {
		name    string
		first   *agent.Key
		wantMsg string
	}{
		{
			name:    "small rsa",
			first:   &agent.Key{Format: weakRSA.Type(), Blob: weakRSA.Marshal()},
			wantMsg: "refusing signing key",
		},
		{
			name:    "dsa",
			first:   &agent.Key{Format: util.InsecureKeyTypeDSA, Blob: dsaBlob},
			wantMsg: "cannot parse key on the agent",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log, hook := logtest.NewNullLogger()
			ks := &KeySignerService{
				log: logrus.NewEntry(log),
				client: &listAgent{keys: []*agent.Key{
					tc.first,
					{Format: edKey.Type(), Blob: edKey.Marshal()},
				}},
			}
			assert.False(t, ks.discoverSigningKey(), "must not fall through to the next key")
			assert.Nil(t, ks.selectedSigningKey)

			var logged bool
			for _, e := range hook.AllEntries() {
				if e.Level == logrus.ErrorLevel && strings.Contains(e.Message, tc.wantMsg) {
					logged = true
				}
			}
			assert.True(t, logged)
		})
	}
}

// recordingSigner records the algorithm a signature was requested with.
type recordingSigner struct {
	pub   ssh.PublicKey
	algos []string
}

func (r *recordingSigner) PublicKey() ssh.PublicKey { return r.pub }

func (r *recordingSigner) Sign(_ io.Reader, _ []byte) (*ssh.Signature, error) {
	r.algos = append(r.algos, "")
	return &ssh.Signature{Format: r.pub.Type(), Blob: []byte{1}}, nil
}

func (r *recordingSigner) SignWithAlgorithm(_ io.Reader, _ []byte, algo string) (*ssh.Signature, error) {
	r.algos = append(r.algos, algo)
	return &ssh.Signature{Format: algo, Blob: []byte{1}}, nil
}

func TestSignTestUsesSHA2ForRSA(t *testing.T) {
	rsaSigner := &recordingSigner{pub: mustPublicKey(t, mustRSAKey(t, 2048))}
	_, err := signTest(rsaSigner, []byte("probe"))
	require.NoError(t, err)
	assert.Equal(t, []string{util.DefaultRSAKeyAlgorithm}, rsaSigner.algos,
		"the readiness probe must not sign with SHA-1 on a FIPS-mode HSM")

	edSigner := &recordingSigner{pub: mustPublicKey(t, mustEd25519Key(t))}
	_, err = signTest(edSigner, []byte("probe"))
	require.NoError(t, err)
	assert.Equal(t, []string{""}, edSigner.algos, "non-RSA keys use their own algorithm")
}
