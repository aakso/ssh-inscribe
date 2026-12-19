package authfile

import (
	"fmt"
	"os"
	"path"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/aakso/ssh-inscribe/internal/auth"
	"github.com/aakso/ssh-inscribe/internal/logging"
)

var testAuth auth.Authenticator

func makeFile(tempDir string, data string, suffix string) string {
	file, err := os.CreateTemp(tempDir, "test")
	if err != nil {
		panic(err)
	}
	defer func() {
		_ = file.Close()
	}()
	_, err = file.WriteString(data)
	if err != nil {
		panic(err)
	}
	name := file.Name()
	if suffix != "" {
		newname := path.Join(path.Dir(name), path.Base(name)+"."+suffix)
		err := os.Rename(name, newname)
		if err != nil {
			panic(err)
		}
		name = newname
	}
	return name
}

func TestMain(m *testing.M) {
	logging.SetLevel(logrus.DebugLevel)
	os.Exit(m.Run())
}

func TestAuthFileParse(t *testing.T) {
	assert := assert.New(t)
	data := `
users:
- name: user1
  password: foo
  principals:
  - p1
  - p2
  extensions:
    foo: ""
- name: user2
  password: $2a$11$aaTtm52uHC5dzqf1CEMzqOQ9Fj1sM5QzliEwmqmcON5XnuCnVUWMi # foo
  principals:
  - p1
  criticalOptions:
    force-command: /bin/true
- name: user3
  principals:
  - p1
- name: user4
  password: foo
  criticaloptions:
    source-address: 10.0.0.0/8
`
	loc := makeFile(t.TempDir(), data, "yaml")
	auth, err := New(&Config{
		Path:  loc,
		Realm: "test",
	})
	assert.NoError(err)
	assert.Equal(map[string]string{"force-command": "/bin/true"}, auth.users["user2"].criticalOptions())
	assert.Equal(map[string]string{"source-address": "10.0.0.0/8"}, auth.users["user4"].criticalOptions())
	testAuth = auth
}

func TestAuthPlainSuccess(t *testing.T) {
	assert := assert.New(t)
	ctx, ok := testAuth.Authenticate(nil, &auth.Credentials{UserIdentifier: "user1", Secret: []byte("foo")})
	assert.True(ok)
	fmt.Println(ctx.GetSubjectName())
}

func TestAuthBcryptSuccess(t *testing.T) {
	assert := assert.New(t)
	ctx, ok := testAuth.Authenticate(nil, &auth.Credentials{UserIdentifier: "user2", Secret: []byte("foo")})
	assert.True(ok)
	fmt.Println(ctx.GetSubjectName())
}

func TestAuthPlainFail(t *testing.T) {
	assert := assert.New(t)
	_, ok := testAuth.Authenticate(nil, &auth.Credentials{UserIdentifier: "user1", Secret: []byte("notcorrect")})
	assert.False(ok)
}

func TestAuthBcryptFail(t *testing.T) {
	assert := assert.New(t)
	_, ok := testAuth.Authenticate(nil, &auth.Credentials{UserIdentifier: "user2", Secret: []byte("notcorrect")})
	assert.False(ok)
}

func TestAuthUnknownUser(t *testing.T) {
	assert := assert.New(t)
	_, ok := testAuth.Authenticate(nil, &auth.Credentials{UserIdentifier: "nonexistent", Secret: []byte("notcorrect")})
	assert.False(ok)
}

func TestAuthEmptyPassword(t *testing.T) {
	assert := assert.New(t)
	_, ok := testAuth.Authenticate(nil, &auth.Credentials{UserIdentifier: "user3", Secret: nil})
	assert.False(ok, "user without a configured password must not be able to log in")
	_, ok = testAuth.Authenticate(nil, &auth.Credentials{UserIdentifier: "user1", Secret: nil})
	assert.False(ok)
}

func TestAuthCriticalOptions(t *testing.T) {
	assert := assert.New(t)
	ctx, ok := testAuth.Authenticate(nil, &auth.Credentials{UserIdentifier: "user2", Secret: []byte("foo")})
	if assert.True(ok) {
		assert.Equal(map[string]string{"force-command": "/bin/true"}, ctx.GetCriticalOptions())
	}
	ctx, ok = testAuth.Authenticate(nil, &auth.Credentials{UserIdentifier: "user4", Secret: []byte("foo")})
	if assert.True(ok) {
		assert.Equal(map[string]string{"source-address": "10.0.0.0/8"}, ctx.GetCriticalOptions())
	}
}

func TestDummyHashMatchesDefaultCost(t *testing.T) {
	// Unknown users are compared against dummyHash to take as long as known
	// users with a default cost hash.
	cost, err := bcrypt.Cost(dummyHash)
	require.NoError(t, err)
	assert.Equal(t, bcrypt.DefaultCost, cost)
}
