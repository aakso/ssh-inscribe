package ui

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ScaleFT/sshkeys"
	"github.com/blang/semver/v4"
	"github.com/chzyer/readline"
	"github.com/go-resty/resty/v2"
	"github.com/skratchdot/open-golang/open"
	"golang.org/x/crypto/ed25519"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/aakso/ssh-inscribe/internal/auth"
	"github.com/aakso/ssh-inscribe/internal/globals"
	"github.com/aakso/ssh-inscribe/internal/server/signapi/objects"
	"github.com/aakso/ssh-inscribe/internal/util"
)

const (
	CredentialTypeUser     = "username"
	CredentialTypePassword = "password"
	CredentialTypePin      = "pin"

	CurrentAPIVersion = "v1"

	// AgentComment is a comment to use for keys on agent.
	AgentComment = "ssh-inscribe managed"

	FederatedAuthenticatorPollInterval = 3

	// DefaultECDSABits and DefaultRSABits are the ad-hoc key sizes used when no
	// size is configured. They match OpenSSH's ssh-keygen defaults.
	DefaultECDSABits = 384
	DefaultRSABits   = 3072
)

const spinner = `\|/-`

type ignoreRedirects struct{}

func (ir *ignoreRedirects) Apply(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

type Client struct {
	Config          *Config
	rest            *resty.Client
	agentClient     agent.Agent
	agentConn       net.Conn
	credentialInput func(name, realm, credentialType, def string) ([]byte, error)

	ca             ssh.PublicKey
	userPrivateKey any
	userCerts      []*ssh.Certificate
	signerToken    []byte
	serverVersion  semver.Version
}

func (c *Client) getCredential(name, realm, credentialType, def string) ([]byte, error) {
	if c.credentialInput == nil {
		c.credentialInput = interactiveCredentialsPrompt
	}
	return c.credentialInput(name, realm, credentialType, def)
}

func (c *Client) AddCA() error {
	if err := c.initREST(); err != nil {
		return fmt.Errorf("could not add ca: %w", err)
	}
	if err := c.checkVersion(); err != nil {
		return fmt.Errorf("could not add ca: %w", err)
	}
	if err := c.authenticate(); err != nil {
		return fmt.Errorf("could not add ca: %w", err)
	}
	if c.Config.CAChallenge {
		return c.caChallenge()
	}
	return c.addCAKey()
}

func (c *Client) ChallengeResponse() error {
	if err := c.initREST(); err != nil {
		return fmt.Errorf("could not add ca: %w", err)
	}
	if err := c.checkVersion(); err != nil {
		return fmt.Errorf("could not add ca: %w", err)
	}
	if err := c.authenticate(); err != nil {
		return fmt.Errorf("could not add ca: %w", err)
	}
	return c.sendChallengeResponse()
}

func (c *Client) GetCA() (ssh.PublicKey, error) {
	if err := c.initREST(); err != nil {
		return nil, fmt.Errorf("could not get ca: %w", err)
	}
	if err := c.checkVersion(); err != nil {
		return nil, fmt.Errorf("could not get ca: %w", err)
	}
	if err := c.discoverCA(); err != nil {
		return nil, fmt.Errorf("could not get ca: %w", err)
	}
	return c.ca, nil
}

func (c *Client) GetServerVersion() (semver.Version, error) {
	if err := c.initREST(); err != nil {
		return semver.Version{}, fmt.Errorf("could not get server version: %w", err)
	}
	if err := c.discoverServerVersion(); err != nil {
		return semver.Version{}, fmt.Errorf("could not get server version: %w", err)
	}
	if c.serverVersion.EQ(semver.Version{}) {
		return semver.Version{}, errors.New("no server version available")
	}
	return c.serverVersion, nil
}

func (c *Client) GetAuthenticators() ([]objects.DiscoverResult, error) {
	if err := c.initREST(); err != nil {
		return nil, fmt.Errorf("could not get ca: %w", err)
	}
	return c.discoverAuthenticators()
}

func (c *Client) Logout() error {
	if err := c.initREST(); err != nil {
		return fmt.Errorf("could not logout: %w", err)
	}
	if err := c.checkVersion(); err != nil {
		return fmt.Errorf("could not logout: %w", err)
	}
	if err := c.discoverCA(); err != nil {
		return fmt.Errorf("could not logout: %w", err)
	}
	if c.Config.UseAgent {
		if err := c.connectAgent(); err != nil {
			return fmt.Errorf("could not logout: %w", err)
		}
		if err := c.deleteCertsFromAgent(); err != nil {
			return fmt.Errorf("could not logout: %w", err)
		}
	}
	return nil
}

func (c *Client) Login() error {
	if err := c.initREST(); err != nil {
		return fmt.Errorf("could not login: %w", err)
	}
	if err := c.checkVersion(); err != nil {
		return fmt.Errorf("could not login: %w", err)
	}
	if err := c.discoverCA(); err != nil {
		return fmt.Errorf("could not login: %w", err)
	}
	if c.Config.UseAgent {
		if err := c.connectAgent(); err != nil {
			return fmt.Errorf("could not login: %w", err)
		}
		if err := c.discoverCertFromAgent(); err != nil {
			return fmt.Errorf("could not login: %w", err)
		}
		if !c.Config.AlwaysRenew && len(c.userCerts) > 0 {
			Log.Debug("certificate found on agent and already valid")
			return nil
		}
	}
	if c.Config.IdentityFile != "" && !c.Config.GenerateKeypair {
		if err := c.discoverIdentityFile(); err != nil {
			return fmt.Errorf("could not login: %w", err)
		}
		if !c.Config.AlwaysRenew && c.userCerts != nil {
			Log.Debug("certificate found from file and already valid")
			return nil
		}
	}
	// Generate ad-hoc keypair in case no private key is provided
	if c.Config.GenerateKeypair && c.userPrivateKey == nil {
		if err := c.generate(); err != nil {
			return fmt.Errorf("could not login: %w", err)
		}
	}
	if c.userPrivateKey == nil {
		return errors.New("could not continue. No private key")
	}
	c.userCerts = nil
	if err := c.authenticate(); err != nil {
		return fmt.Errorf("could not login: %w", err)
	}
	if err := c.sign(); err != nil {
		return fmt.Errorf("could not login: %w", err)
	}
	if c.Config.UseAgent {
		if err := c.storeInAgent(); err != nil {
			return fmt.Errorf("could not store certificate to an agent: %w", err)
		}
	}
	if c.Config.IdentityFile != "" && c.Config.WriteCert {
		if err := c.storeInFile(); err != nil {
			return fmt.Errorf("could not store certificate to a file: %w", err)
		}
	}
	if !c.Config.UseAgent && !c.Config.WriteCert {
		for _, cert := range c.userCerts {
			fmt.Printf("%s", ssh.MarshalAuthorizedKey(cert))
		}
	}
	if !c.Config.Quiet {
		for i, cert := range c.userCerts {
			if i > 0 {
				fmt.Println()
			}
			if len(c.userCerts) > 1 {
				fmt.Printf("CERT DETAILS (%d/%d):\n", i+1, len(c.userCerts))
			} else {
				fmt.Println("CERT DETAILS:")
			}
			if err := c.printCertificate(os.Stdout, cert); err != nil {
				return err
			}
		}
	}
	return nil
}

// Add CA key to server from file.
func (c *Client) addCAKey() error {
	log := Log.WithField("action", "addCAKey")
	log.Debug("reading ca key file")
	var (
		content []byte
		err     error
	)
	if c.Config.CAKeyFile == "" {
		fmt.Println("Paste in the private key. End of file terminates (Ctrl+d).")
		err = readMultipleLines("> ", func(l []byte) bool {
			content = append(content, l...)
			content = append(content, '\n')
			return true
		})
		if err != nil {
			return err
		}
	} else {
		content, err = os.ReadFile(c.Config.CAKeyFile)
		if err != nil {
			return fmt.Errorf("could not open ca key file: %w", err)
		}
	}
	key, err := c.parsePrivateKey(content, "CA private key")
	if err != nil {
		return fmt.Errorf("could not parse ca key: %w", err)
	}
	content, err = marshalPrivateKey(key)
	if err != nil {
		return fmt.Errorf("could not marshal ca key: %w", err)
	}
	log.Debug("sending ca key to the server")
	res, err := c.newReq().
		SetHeader("X-Auth", fmt.Sprintf("Bearer %s", c.signerToken)).
		SetBody(content).
		Post(c.urlFor("ca"))
	if err != nil {
		return fmt.Errorf("could not send key: %w", err)
	}
	if res.StatusCode() != http.StatusAccepted {
		return fmt.Errorf("could not send key, got code %d and message: %s", res.StatusCode(), serverMessage(res))
	}
	log.Debug("sent ca key to the server")
	return nil
}

// marshalPrivateKey encodes ed25519 and ECDSA keys as openssh-key-v1, the only
// format OpenSSH supports for ed25519, and other keys as PEM.
func marshalPrivateKey(key any) ([]byte, error) {
	switch key.(type) {
	case ed25519.PrivateKey, *ed25519.PrivateKey, *ecdsa.PrivateKey:
		block, err := ssh.MarshalPrivateKey(key, "")
		if err != nil {
			return nil, err
		}
		return pem.EncodeToMemory(block), nil
	default:
		return sshkeys.Marshal(key, &sshkeys.MarshalOptions{Format: sshkeys.FormatClassicPEM})
	}
}

func (c *Client) caChallenge() error {
	log := Log.WithField("action", "addCAKeyViaChallenge")
	log.Debug("reading ca key file")
	var (
		content []byte
		err     error
	)
	if c.Config.CAKeyFile == "" {
		fmt.Println("Paste in the private key. End of file terminates (Ctrl+d).")
		err = readMultipleLines("> ", func(l []byte) bool {
			content = append(content, l...)
			content = append(content, '\n')
			return true
		})
		if err != nil {
			return err
		}
	} else {
		content, err = os.ReadFile(c.Config.CAKeyFile)
		if err != nil {
			return fmt.Errorf("could not open ca key file: %w", err)
		}
	}
	log.Debug("sending ca key to the server to initiate challenge")
	res, err := c.newReq().
		SetHeader("X-Auth", fmt.Sprintf("Bearer %s", c.signerToken)).
		SetBody(content).
		Post(c.urlFor("ca") + "?init_challenge=true")
	if err != nil {
		return fmt.Errorf("could not send key: %w", err)
	}
	if res.StatusCode() != http.StatusAccepted {
		return fmt.Errorf("could not send key, got code %d and message: %s", res.StatusCode(), serverMessage(res))
	}
	log.Debug("initiated a CA challenge")
	fmt.Printf("Challenge:\n%v\n", util.TerminalSafe(string(res.Body())))
	return nil
}

func (c *Client) sendChallengeResponse() error {
	log := Log.WithField("action", "sendChallengeResponse")
	challenge, err := c.getCredential("ca-challenge", "signer", "challenge", "")
	if err != nil {
		return err
	}
	response, err := c.getCredential("ca-challenge-response", "signer", CredentialTypePassword, "")
	if err != nil {
		return err
	}
	log.Debug("sending challenge-response to the server")
	res, err := c.newReq().
		SetHeader("X-Auth", fmt.Sprintf("Bearer %s", c.signerToken)).
		SetBody(challenge).
		SetBasicAuth("", string(response)).
		Post(c.urlFor("ca/response"))
	if err != nil {
		return fmt.Errorf("could not send challenge-response: %w", err)
	}
	if res.StatusCode() != http.StatusOK {
		return fmt.Errorf("could not send challenge-response, got code %d and message: %s", res.StatusCode(), serverMessage(res))
	}
	log.Debug("sent challenge-response to the server")
	return nil
}

// GeneratedKeyType returns the SSH public key type of the ad-hoc keypair, for
// example "ecdsa-sha2-nistp384" or "ssh-rsa". It is empty when no keypair type
// is configured.
func (c *Config) GeneratedKeyType() (string, error) {
	switch strings.ToLower(c.GenerateKeypairType) {
	case "":
		return "", nil
	case "rsa":
		return ssh.KeyAlgoRSA, nil
	case "ed25519":
		return ssh.KeyAlgoED25519, nil
	case "ecdsa":
		switch c.GenerateKeypairSize {
		case 0, DefaultECDSABits:
			return ssh.KeyAlgoECDSA384, nil
		case 256:
			return ssh.KeyAlgoECDSA256, nil
		case 521:
			return ssh.KeyAlgoECDSA521, nil
		default:
			return "", fmt.Errorf("invalid ECDSA key size %d, valid sizes are 256, 384 and 521 (the default key type is now ecdsa, use --keytype rsa for an RSA key)", c.GenerateKeypairSize)
		}
	default:
		return "", fmt.Errorf("invalid keypair type %q, valid types are ecdsa, ed25519 and rsa", c.GenerateKeypairType)
	}
}

// generate generates an ad-hoc keypair.
func (c *Client) generate() error {
	var (
		key any
		err error
	)
	log := Log.WithField("action", "generate").
		WithField("type", c.Config.GenerateKeypairType)
	keyType, err := c.Config.GeneratedKeyType()
	if err != nil {
		return err
	}
	size := c.Config.GenerateKeypairSize
	switch keyType {
	case ssh.KeyAlgoRSA:
		if size == 0 {
			size = DefaultRSABits
		}
		if size < auth.MinUserRSAKeyBits {
			return fmt.Errorf("RSA key size %d is below the minimum of %d bits the server accepts", size, auth.MinUserRSAKeyBits)
		}
		log = log.WithField("size", size)
		key, err = rsa.GenerateKey(rand.Reader, size)
		if err != nil {
			return fmt.Errorf("could not generate RSA key: %w", err)
		}
	case ssh.KeyAlgoED25519:
		log = log.WithField("size", ed25519.PrivateKeySize)
		if size != 0 {
			log.Warn("key size does not apply to ed25519 keys, ignoring")
		}
		_, edKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return fmt.Errorf("could not generate ed25519 key: %w", err)
		}
		// Workaround: store ed25519 as pointer to slice as that is what
		// golang.org/x/crypto/ssh parsing functions return
		key = &edKey
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		curve := keypairCurve(keyType)
		log = log.WithField("size", curve.Params().BitSize)
		key, err = ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return fmt.Errorf("could not generate ECDSA key: %w", err)
		}
	default:
		return fmt.Errorf("unsupported keypair type %q", keyType)
	}
	log.Debug("generated keypair")
	c.userPrivateKey = key
	return nil
}

// keypairCurve returns the curve for an ECDSA key type.
func keypairCurve(keyType string) elliptic.Curve {
	switch keyType {
	case ssh.KeyAlgoECDSA256:
		return elliptic.P256()
	case ssh.KeyAlgoECDSA521:
		return elliptic.P521()
	default:
		return elliptic.P384()
	}
}

func (c *Client) windowsStoreInAgentWorkaround(addedKey *agent.AddedKey) error {
	// At the moment Microsoft's ssh-agent doesn't seem to support constraints
	// Add this workaround to try to add the without them and warn the user
	log := Log.WithField("action", "windowsStoreInAgentWorkaround")
	log.Warn("Failed to add key to the agent. Running on Windows, trying to add the key without constraints")
	// We need to reconnect after a failure
	if err := c.connectAgent(); err != nil {
		return err
	}
	addedKey.LifetimeSecs = 0
	addedKey.ConfirmBeforeUse = false
	return c.agentClient.Add(*addedKey)
}

// storeInAgent stores the signed certs to an ssh-agent and removes all other instances of certificates
// signed by the CA.
func (c *Client) storeInAgent() error {
	log := Log.WithField("action", "storeInAgent")
	log.Debug("cleaning up old certificates")
	err := c.deleteCertsFromAgent()
	if err != nil {
		return err
	}

	for i, cert := range c.userCerts {
		// Find out if our private key is already in the agent. In that case let us not
		// add time constraint to it
		keyInAgent := i > 0
		if i == 0 {
			err = iterAgentKeys(c.agentClient, func(key ssh.PublicKey, _ string) error {
				if bytes.Equal(key.Marshal(), cert.Key.Marshal()) {
					log.Debug("private key already in agent")
					keyInAgent = true
				}
				return nil
			})
			if err != nil {
				return fmt.Errorf("could not get agent keys: %w", err)
			}
		}

		lifetime := util.AgentLifetime(cert, time.Now())
		addedKey := agent.AddedKey{
			PrivateKey:       c.userPrivateKey,
			Certificate:      cert,
			Comment:          AgentComment,
			LifetimeSecs:     lifetime,
			ConfirmBeforeUse: c.Config.AgentConfirm,
		}
		microsoftSSHAgent := false
		if err := c.agentClient.Add(addedKey); err != nil {
			if runtime.GOOS == "windows" {
				err = c.windowsStoreInAgentWorkaround(&addedKey)
				microsoftSSHAgent = true
			}
			if err != nil {
				return fmt.Errorf("could not add to agent: %w", err)
			}
		}
		log.WithField("keyid", cert.KeyId).
			WithField("confirm_before_use", c.Config.AgentConfirm).
			WithField("lifetime_secs", addedKey.LifetimeSecs).Debug("added certificate")

		// Microsoft ssh-agent seems to overwrite the certificate
		if !keyInAgent && !microsoftSSHAgent {
			addedKey = agent.AddedKey{
				PrivateKey:       c.userPrivateKey,
				Comment:          AgentComment,
				LifetimeSecs:     lifetime,
				ConfirmBeforeUse: c.Config.AgentConfirm,
			}
			if err := c.agentClient.Add(addedKey); err != nil {
				if runtime.GOOS == "windows" {
					err = c.windowsStoreInAgentWorkaround(&addedKey)
				}
				if err != nil {
					return fmt.Errorf("could not add to agent: %w", err)
				}
			}
			log.WithField("lifetime_secs", addedKey.LifetimeSecs).
				WithField("confirm_before_use", addedKey.ConfirmBeforeUse).Debug("added private key")
		} else if c.Config.AgentConfirm {
			log.Warning("agent confirmation requested but the private key is already in the agent, not adding the constraint")
		}
	}
	return nil
}

func (c *Client) storeInFile() error {
	log := Log.WithField("action", "storeInFile")
	// If we have been requested to generate a keypair, save it
	if c.Config.GenerateKeypair {
		closeFile := func(f *os.File) {
			if err := f.Close(); err != nil {
				log.WithError(err).Warn("failed to close file")
			}
		}

		privFile := c.Config.IdentityFile
		if abs, _ := filepath.Abs(privFile); abs != "" {
			privFile = abs
		}
		// Save private
		log.WithField("file", privFile).Debug("saving to file")
		fhPriv, err := os.OpenFile(c.Config.IdentityFile, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return fmt.Errorf("could not save to file: %w", err)
		}
		// O_CREATE mode does not apply to an existing file
		if err := fhPriv.Chmod(0o600); err != nil {
			closeFile(fhPriv)
			return fmt.Errorf("could not set private key file permissions: %w", err)
		}
		defer closeFile(fhPriv)
		content, err := marshalPrivateKey(c.userPrivateKey)
		if err != nil {
			return fmt.Errorf("could not marshal private key: %w", err)
		}
		if _, err := fhPriv.Write(content); err != nil {
			return fmt.Errorf("could not write private key: %w", err)
		}
		fmt.Println(privFile)
		log.WithField("file", privFile).Debug("saved to file")

		// Save public
		pubFile := c.Config.IdentityFile + ".pub"
		if abs, _ := filepath.Abs(pubFile); abs != "" {
			pubFile = abs
		}
		log.WithField("file", pubFile).Debug("saving to file")
		fhPub, err := os.Create(pubFile) //nolint:gosec // path derived from the user supplied identity file
		if err != nil {
			return fmt.Errorf("could not save to file: %w", err)
		}
		defer closeFile(fhPub)
		signer, err := ssh.NewSignerFromKey(c.userPrivateKey)
		if err != nil {
			return fmt.Errorf("unexpected error: %w", err)
		}
		if _, err := fhPub.Write(ssh.MarshalAuthorizedKey(signer.PublicKey())); err != nil {
			return fmt.Errorf("could not write public key: %w", err)
		}
		fmt.Println(pubFile)
		log.WithField("file", pubFile).Debug("saved to file")
	}

	multipleCerts := len(c.userCerts) > 1
	createdFileHandles := make([]*os.File, 0, len(c.userCerts))
	defer func() {
		for _, fh := range createdFileHandles {
			_ = fh.Close()
		}
	}()
	for i, cert := range c.userCerts {
		var certFile string
		if multipleCerts {
			certFile = fmt.Sprintf("%s-cert%d.pub", c.Config.IdentityFile, i+1)
		} else {
			certFile = c.Config.IdentityFile + "-cert.pub"
		}
		if abs, _ := filepath.Abs(certFile); abs != "" {
			certFile = abs
		}
		log.WithField("file", certFile).Debug("saving to file")
		fh, err := os.Create(certFile) //nolint:gosec // path derived from the user supplied identity file
		if err != nil {
			return fmt.Errorf("could not save to file: %w", err)
		}
		createdFileHandles = append(createdFileHandles, fh)
		if _, err := fh.Write(ssh.MarshalAuthorizedKey(cert)); err != nil {
			return fmt.Errorf("could not save to file: %w", err)
		}
		fmt.Println(certFile)
		log.WithField("file", certFile).Debug("saved to file")
	}

	return nil
}

// sign requests signed certificate from the server.
func (c *Client) sign() error {
	log := Log.WithField("action", "sign")
	log.Debug("requesting certificate")
	signer, err := ssh.NewSignerFromKey(c.userPrivateKey)
	if err != nil {
		return fmt.Errorf("unexpected error: %w", err)
	}
	req := c.newReq().
		SetHeader("X-Auth", fmt.Sprintf("Bearer %s", c.signerToken)).
		SetBody(ssh.MarshalAuthorizedKey(signer.PublicKey()))

	if c.Config.CertLifetime != 0 {
		expires := time.Now().Add(c.Config.CertLifetime).Format(time.RFC3339)
		req.SetQueryParam("expires", expires)
	}
	if c.Config.IncludePrincipals != "" {
		req.SetQueryParam("include_principals", c.Config.IncludePrincipals)
	}
	if c.Config.ExcludePrincipals != "" {
		req.SetQueryParam("exclude_principals", c.Config.ExcludePrincipals)
	}
	if c.Config.SigningOption != "" {
		req.SetQueryParam("signing_option", c.Config.SigningOption)
	}
	if c.Config.MaxPrincipalsPerCertificate > 0 {
		req.SetQueryParam("max_principals_per_certificate",
			strconv.FormatInt(int64(c.Config.MaxPrincipalsPerCertificate), 10))
	}

	res, err := req.Post(c.urlFor("sign"))
	if err != nil {
		return fmt.Errorf("could not sign: %w", err)
	}
	if res.StatusCode() != http.StatusOK {
		return fmt.Errorf("could not sign got code %d and message: %s", res.StatusCode(), serverMessage(res))
	}

	rawCerts := res.Body()
	for len(rawCerts) > 0 {
		var pubKey ssh.PublicKey
		pubKey, _, _, rawCerts, err = ssh.ParseAuthorizedKey(rawCerts)
		if err != nil {
			return fmt.Errorf("cannot parse ssh public key: %w", err)
		}
		cert, _ := pubKey.(*ssh.Certificate)
		if cert == nil {
			return fmt.Errorf("could not parse certificate. Unexpected type %T", pubKey)
		}
		c.userCerts = append(c.userCerts, cert)
		log.WithField("keyid", cert.KeyId).Debug("certificate received")
	}
	return nil
}

func (c *Client) authenticateFederated(authName, authRealm string) error {
	log := Log.WithField("action", "authenticateFederated").
		WithField("authenticator", authName)
	log.Debug("making initial authentication request to get the auth url")
	initial := true
	req := c.newReq()
	for i := 0; true; i++ {
		if c.signerToken != nil {
			req.SetHeader("X-Auth", fmt.Sprintf("Bearer %s", c.signerToken))
		}
		res, err := req.Post(c.urlFor("auth/" + authName))
		if err != nil {
			return fmt.Errorf("could not authenticate: %w", err)
		}
		switch res.StatusCode() {
		case http.StatusSeeOther:
			c.signerToken = res.Body()
			if initial {
				url := res.Header().Get("Location")
				openFederatedAuthURL(url)
			}
			fmt.Printf("\rWaiting for authentication to complete for %q (%s) %s ",
				authName,
				util.TerminalSafe(authRealm),
				string(spinner[i%4]))
			time.Sleep(FederatedAuthenticatorPollInterval * time.Second)
			initial = false
		case http.StatusOK:
			fmt.Println()
			c.signerToken = res.Body()
			log.Debug("authentication successful")
			return nil
		case http.StatusUnauthorized:
			return errors.New("authentication failed")
		default:
			return fmt.Errorf("unknown federated auth response: %d", res.StatusCode())
		}
	}
	return errors.New("could not authenticate")
}

func (c *Client) discoverAuthenticators() ([]objects.DiscoverResult, error) {
	log := Log.WithField("action", "discoverAuthenticators")
	log.Debug("discovering authenticators")
	res, err := c.newReq().
		SetResult([]objects.DiscoverResult{}).
		Get(c.urlFor("auth"))
	if err != nil {
		return nil, fmt.Errorf("could not discover authenticators: %w", err)
	}
	discoverResult, _ := res.Result().(*[]objects.DiscoverResult)
	if discoverResult == nil {
		return nil, errors.New("could not parse auth discovery result")
	}
	return *discoverResult, nil
}

// authenticate performs authentication discovery and login.
func (c *Client) authenticate() error {
	log := Log.WithField("action", "authenticate")
	log.Debug("discovering authenticators")

	discoverResult, err := c.discoverAuthenticators()
	if err != nil {
		return err
	}

	// Make the final authenticator list based on user request or the
	// default setting in server configuration
	var (
		defaultAuthenticators []objects.DiscoverResult
		finalAuthenticators   []objects.DiscoverResult
	)
	availableAuthenticators := map[string]objects.DiscoverResult{}
	for _, au := range discoverResult {
		if au.Default {
			defaultAuthenticators = append(defaultAuthenticators, au)
		}
		availableAuthenticators[au.AuthenticatorName] = au
	}
	switch {
	case len(c.Config.LoginAuthEndpoints) > 0:
		for _, v := range c.Config.LoginAuthEndpoints {
			au, ok := availableAuthenticators[v]
			if !ok {
				return fmt.Errorf("unknown auth endpoint name: %s", v)
			}
			finalAuthenticators = append(finalAuthenticators, au)
		}
	case len(defaultAuthenticators) > 0:
		finalAuthenticators = defaultAuthenticators
	case len(discoverResult) > 0:
		finalAuthenticators = append(finalAuthenticators, discoverResult[0])
	default:
		return errors.New("cannot continue, no authenticators returned from the server")
	}
	log.WithField("authenticator_list", finalAuthenticators).Debug("begin authentication")

outer:
	for _, au := range finalAuthenticators {
		var (
			userName string
			err      error
		)
		for {
			var (
				cred   []byte
				secret string
			)
			switch au.AuthenticatorCredentialType {
			case auth.CredentialUserPassword:
				if userName == "" {
					userName = getCurrentUsername()
				}
				if cred, err = c.getCredential(au.AuthenticatorName, au.AuthenticatorRealm, CredentialTypeUser, userName); err != nil {
					return err
				}
				userName = string(cred)
				if cred, err = c.getCredential(au.AuthenticatorName, au.AuthenticatorRealm, CredentialTypePassword, ""); err != nil {
					return err
				}
				secret = string(cred)
			case auth.CredentialPin:
				if cred, err = c.getCredential(au.AuthenticatorName, au.AuthenticatorRealm, CredentialTypePin, ""); err != nil {
					return err
				}
				secret = string(cred)
			case auth.CredentialFederated:
				if err = c.authenticateFederated(au.AuthenticatorName, au.AuthenticatorRealm); err != nil {
					return err
				}
				continue outer
			default:
				return fmt.Errorf("unknown credential type %q", au.AuthenticatorCredentialType)
			}
			log.WithField("authenticator", au.AuthenticatorName).Debug("authenticating")
			// Send Credentials
			req := c.newReq().SetBasicAuth(userName, secret)
			if c.signerToken != nil {
				req.SetHeader("X-Auth", fmt.Sprintf("Bearer %s", c.signerToken))
			}
			res, err := req.Post(c.urlFor("auth/" + au.AuthenticatorName))
			if err != nil {
				return fmt.Errorf("could not authenticate: %w", err)
			}
			if res.StatusCode() == http.StatusOK {
				c.signerToken = res.Body()
				log.WithField("authenticator", au.AuthenticatorName).Debug("authentication successful")
				break
			}
			log.WithField("authenticator", au.AuthenticatorName).Debug("authentication failed")
			fmt.Println("Authentication failed.")
		}
	}
	return nil
}

// parsePrivateKey parses the private key and decrypts it if necessary.
func (c *Client) parsePrivateKey(raw []byte, desc string) (any, error) {
	log := Log.WithField("action", "parsePrivateKey")
	var secret []byte
	haveSecret := false
	for {
		key, err := sshkeys.ParseEncryptedRawPrivateKey(raw, secret)
		if err == nil {
			return key, nil
		}
		var missing *ssh.PassphraseMissingError
		if !errors.As(err, &missing) || haveSecret {
			return nil, err
		}
		log.Debug("encrypted private key")
		if secret, err = c.getCredential("private key", desc, CredentialTypePassword, ""); err != nil {
			return nil, err
		}
		haveSecret = true
	}
}

// discoverIdentityFile discovers users private key and certificate from file.
func (c *Client) discoverIdentityFile() error {
	log := Log.WithField("action", "discoverIdentityFile")
	log.Debug("reading identity file")
	content, err := os.ReadFile(c.Config.IdentityFile)
	if err != nil {
		return fmt.Errorf("could not open identity file: %w", err)
	}
	key, err := c.parsePrivateKey(content, c.Config.IdentityFile)
	if err != nil {
		return fmt.Errorf("could not parse private key: %w", err)
	}
	c.userPrivateKey = key
	log.Debug("parsed identity file")

	// Certificate
	certFiles := []string{
		c.Config.IdentityFile + "-cert.pub",
		c.Config.IdentityFile + "-cert1.pub",
	}
	for _, certFile := range certFiles {
		log := log.WithField("file", certFile)
		content, err = os.ReadFile(certFile) //nolint:gosec // path derived from the user supplied identity file
		if os.IsNotExist(err) {
			log.Debug("no certificate file found")
			continue
		} else if err != nil {
			return fmt.Errorf("could not open certificate file: %w", err)
		}
		log.Debug("found certificate")

		parsed, _, _, _, err := ssh.ParseAuthorizedKey(content)
		if err != nil {
			return fmt.Errorf("could not parse certificate file %q: %w", certFile, err)
		}
		cert, _ := parsed.(*ssh.Certificate)
		if cert == nil {
			return errors.New("could not parse certificate")
		}
		if !shallowCertChecker(cert, c.ca) {
			log.WithField("keyid", cert.KeyId).Debug("invalid or expired certificate, skipping")
			continue
		}
		log.WithField("keyid", cert.KeyId).Debug("parsed certificate")
		c.userCerts = append(c.userCerts, cert)
	}

	return nil
}

// discoverCA discovers the signing ca from remote server.
func (c *Client) discoverCA() error {
	log := Log.WithField("action", "discoverCA")
	if c.ca != nil {
		return nil
	}
	log.Debug("discovering ca")
	res, err := c.newReq().Get(c.urlFor("ca"))
	if err != nil {
		return fmt.Errorf("could not discover CA: %w", err)
	}
	if res.StatusCode() != http.StatusOK {
		return fmt.Errorf("could not discover CA, got code %d and message: %s", res.StatusCode(), serverMessage(res))
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(res.Body())
	if err != nil {
		return fmt.Errorf("could not parse CA key: %w", err)
	}
	log.WithField("fingerprint", ssh.FingerprintSHA256(key)).Debug("discovered ca")
	c.ca = key
	return nil
}

func (c *Client) discoverServerVersion() error {
	log := Log.WithField("action", "discoverServerVersion")
	log.Debug("query server version")
	res, err := c.newReq().Get("/version")
	if err != nil {
		return fmt.Errorf("could not get server version: %w", err)
	}
	if res.StatusCode() != http.StatusOK {
		log.Debug("no version endpoint available, ignoring")
		return nil
	}
	ver, err := semver.Parse(string(res.Body()))
	if err != nil {
		return fmt.Errorf("could not parse server version: %w", err)
	}
	c.serverVersion = ver
	return nil
}

func (c *Client) checkVersion() error {
	log := Log.WithField("action", "checkVersion")
	log = log.WithField("client_version", globals.Version())
	if c.serverVersion.EQ(semver.Version{}) {
		if err := c.discoverServerVersion(); err != nil {
			return fmt.Errorf("could not validate server version: %w", err)
		}
	} else {
		return nil
	}
	log = log.WithField("server_version", c.serverVersion)

	if c.serverVersion.EQ(semver.Version{}) {
		log.Info("Server version is unknown. Things should work but notify your administrator about this")
		return nil
	}

	if globals.IsSnapshotVersion(c.serverVersion) || globals.IsSnapshotVersion(globals.Version()) {
		log.Debug("you are running a development version. Skipping version checks")
		return nil
	}

	if c.serverVersion.Major != globals.Version().Major {
		log.Error("major version mismatch. Expect errors to happen")
		return nil
	}

	if c.serverVersion.GT(globals.Version()) {
		log.Info("server is running a newer version. Consider installing an updated client")
	}

	if globals.Version().GT(c.serverVersion) {
		log.Info("client version is newer. Things should work but notify your administrator about this")
	}
	return nil
}

// connectAgent connects to an SSH agent
func (c *Client) connectAgent() error {
	conn, err := util.DialAuthSock("")
	if err != nil {
		return fmt.Errorf("could not connect to ssh-agent: %w", err)
	}
	Log.WithField("socket", conn.RemoteAddr()).Debug("connecting to ssh-agent")
	c.agentConn = conn
	agentClient := agent.NewClient(c.agentConn)
	if _, err := agentClient.List(); err != nil {
		return fmt.Errorf("could not connect to ssh-agent: %w", err)
	}
	c.agentClient = agentClient
	Log.WithField("socket", conn.RemoteAddr()).Debug("connected to ssh-agent")
	return nil
}

// discoverCertFromAgent discovers certificates from agent.
func (c *Client) discoverCertFromAgent() error {
	log := Log.WithField("action", "discoverCertFromAgent")
	log.Debug("discovering certificates from the agent")
	// Only clients that generate a key filter by its type. A key size left over
	// from a previous key type must not break logins that never generate a key.
	var keyType string
	var err error
	if c.Config.GenerateKeypair {
		if keyType, err = c.Config.GeneratedKeyType(); err != nil {
			return err
		}
	}
	err = iterAgentKeys(c.agentClient, func(key ssh.PublicKey, _ string) error {
		cert, _ := key.(*ssh.Certificate)
		if cert == nil {
			return nil
		}
		log := log.WithField("keyid", cert.KeyId).
			WithField("signature_format", cert.Signature.Format).
			WithField("key_type", strings.TrimPrefix(cert.Key.Type(), "ssh-"))
		log.Debug("checking cert")
		if !shallowCertChecker(cert, c.ca) {
			log.Debug("skipping cert, not valid")
			return nil
		}
		if cert.Signature.Format != util.SignatureFormatFromSigningOptionAndCA(c.Config.SigningOption, c.ca) {
			log.WithField("chosen_signature_format", util.SignatureFormatFromSigningOptionAndCA(c.Config.SigningOption, c.ca)).
				Debug("cert valid but has different signature format")
			return nil
		}
		if keyType != "" && cert.Key.Type() != keyType {
			log.WithField("chosen_key_type", keyType).
				Debug("cert valid but has different key type")
			return nil
		}
		c.userCerts = append(c.userCerts, cert)
		log.Debug("found cert")
		return nil
	})
	if err != nil {
		return fmt.Errorf("could not discover certificate: %w", err)
	}
	return nil
}

func (c *Client) deleteCertsFromAgent() error {
	log := Log.WithField("action", "deleteCertsFromAgent")
	log.Debug("deleting certificates from the agent")

	var keyType string
	var err error
	if c.Config.GenerateKeypair {
		if keyType, err = c.Config.GeneratedKeyType(); err != nil {
			return err
		}
	}
	var removeCerts []*ssh.Certificate
	keyReferences := make(map[string]int)
	err = iterAgentKeys(c.agentClient, func(key ssh.PublicKey, _ string) error {
		cert, _ := key.(*ssh.Certificate)
		if cert == nil {
			return nil
		}
		keyReferences[ssh.FingerprintSHA256(cert.Key)]++
		if !bytes.Equal(cert.SignatureKey.Marshal(), c.ca.Marshal()) {
			return nil
		}
		if cert.Signature.Format != util.SignatureFormatFromSigningOptionAndCA(c.Config.SigningOption, c.ca) {
			return nil
		}
		if keyType != "" && cert.Key.Type() != keyType {
			return nil
		}
		removeCerts = append(removeCerts, cert)
		keyReferences[ssh.FingerprintSHA256(cert.Key)]--

		return nil
	})
	if err != nil {
		return fmt.Errorf("could not query certs: %w", err)
	}

	if len(removeCerts) == 0 {
		return nil
	}

	for _, cert := range removeCerts {
		log.WithField("keyid", cert.KeyId).
			WithField("signature_format", cert.Signature.Format).Debug("removing certificate")
		if err := c.agentClient.Remove(cert); err != nil {
			return fmt.Errorf("could not remove from agent: %w", err)
		}

		// Also remove key for the certificate if it is managed by us and has no referencing certs
		err = iterAgentKeys(c.agentClient, func(key ssh.PublicKey, comment string) error {
			if !bytes.Equal(key.Marshal(), cert.Key.Marshal()) {
				return nil
			}
			if comment != AgentComment {
				return nil
			}
			if keyReferences[ssh.FingerprintSHA256(key)] > 0 {
				return nil
			}
			if err := c.agentClient.Remove(key); err != nil {
				return err
			}
			log.WithField("key", ssh.FingerprintSHA256(key)).Debug("removing associated key")
			return nil
		})
		if err != nil {
			return fmt.Errorf("could not remove associated key: %w", err)
		}
	}
	return nil
}

func (c *Client) checkReady() error {
	log := Log.WithField("action", "checkReady").
		WithField("target", c.rest.BaseURL)
	log.Debug("query server readiness")
	res, err := c.newReq().Get(c.urlFor("ready"))
	if err != nil {
		return fmt.Errorf("could not check readiness: %w", err)
	}
	if res.StatusCode() != http.StatusNoContent {
		return fmt.Errorf("got code %d and message: %s", res.StatusCode(), serverMessage(res))
	}
	return nil
}

func (c *Client) initREST() error {
	log := Log.WithField("action", "initREST")
	if c.Config.URL == "" {
		return errors.New("empty server URL")
	}
	parsed, err := url.Parse(c.Config.URL)
	if err != nil {
		return fmt.Errorf("cannot parse url: %w", err)
	}
	if c.Config.Retries < 0 {
		return errors.New("retries cannot be negative")
	}
	rest := resty.New().
		SetDisableWarn(true).
		SetBaseURL(c.Config.URL).
		SetTimeout(c.Config.Timeout).
		SetRetryCount(c.Config.Retries).
		SetRedirectPolicy(&ignoreRedirects{})

	if parsed.Scheme == "https" {
		rest.SetScheme("https")
		rest.SetTLSClientConfig(&tls.Config{
			ServerName:         parsed.Hostname(),
			InsecureSkipVerify: c.Config.Insecure, //nolint:gosec // explicit user opt-in
			MinVersion:         tls.VersionTLS12,
		})
	} else {
		rest.SetScheme("http")
		log.Warn("You should really not use unencrypted connection")
	}

	rest.Header.Set("User-Agent", globals.ClientUserAgent)
	rest.Header.Set("X-Version", globals.Version().String())
	if c.Config.Debug {
		// resty's default logger writes to stderr; escape everything it
		// prints, including the server-provided status line.
		rest.SetDebug(true).
			SetLogger(newDebugLogger()).
			OnRequestLog(redactRequestLog).
			OnResponseLog(redactResponseLog)
	} else {
		rest.SetLogger(discardLogger{})
	}
	c.rest = rest

	// Let's not use Resty's SRV mechanism as we need to be connected to the same server for
	// the duration of the session to make federated auth work.
	srvCtx, cancel := context.WithTimeout(context.Background(), c.Config.Timeout)
	defer cancel()
	if name, addrs, err := net.DefaultResolver.LookupSRV(srvCtx, parsed.Scheme, "tcp", parsed.Hostname()); err == nil {
		log.WithField("SRV", name).Debug("discovering with SRV records")
		for _, addr := range addrs {
			parsed.Host = fmt.Sprintf("%s:%d", addr.Target, addr.Port)
			rest.SetBaseURL(parsed.String())
			log := log.WithField("target", parsed.String())
			if err := c.checkReady(); err != nil {
				log.WithError(err).Debug("skipping")
			} else {
				break
			}
		}
	}

	return nil
}

func (c *Client) printCertificate(w io.Writer, cert *ssh.Certificate) error {
	var b strings.Builder
	validFrom := util.CertTime(cert.ValidAfter)
	validTo := util.CertTime(cert.ValidBefore)
	fmt.Fprintf(&b, "%20s: %s (%s)", "Fingerprint",
		ssh.FingerprintSHA256(cert.Key),
		ssh.FingerprintLegacyMD5(cert.Key))
	fmt.Fprintf(&b, "\n%20s: %s (%s)", "CA Fingerprint",
		ssh.FingerprintSHA256(c.ca),
		ssh.FingerprintLegacyMD5(c.ca))
	fmt.Fprintf(&b, "\n%20s: %s", "CA Signature Format",
		util.TerminalSafe(cert.Signature.Format))
	fmt.Fprintf(&b, "\n%20s: %s", "KeyId", util.TerminalSafe(cert.KeyId))
	fmt.Fprintf(&b, "\n%20s: %s", "Valid from", validFrom)
	if cert.ValidBefore == ssh.CertTimeInfinity {
		fmt.Fprintf(&b, "\n%20s: %s", "Valid to", "forever")
	} else {
		fmt.Fprintf(&b, "\n%20s: %s", "Valid to", validTo)
	}
	if cert.ValidBefore != ssh.CertTimeInfinity && validTo.After(time.Now()) {
		fmt.Fprintf(&b, " (expires in %s)", time.Until(validTo))
	}
	fmt.Fprintf(&b, "\n%20s:", "Principals")
	for _, p := range cert.ValidPrincipals {
		fmt.Fprintf(&b, "\n%20s  %s", " ", util.TerminalSafe(p))
	}
	fmt.Fprintf(&b, "\n%20s:", "Critical Options")
	for k, v := range cert.CriticalOptions {
		fmt.Fprintf(&b, "\n%20s  %s %s", " ", util.TerminalSafe(k), util.TerminalSafe(v))
	}
	fmt.Fprintf(&b, "\n%20s:", "Extensions")
	for k, v := range cert.Extensions {
		fmt.Fprintf(&b, "\n%20s  %s %s", " ", util.TerminalSafe(k), util.TerminalSafe(v))
	}
	b.WriteString("\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// serverMessage returns the body of an error response for printing, without
// the trailing line ending some handlers add.
func serverMessage(res *resty.Response) string {
	return util.TerminalSafe(strings.TrimRight(string(res.Body()), "\r\n"))
}

func (c *Client) newReq() *resty.Request {
	return c.rest.R()
}

const redacted = "<redacted>"

// Headers carrying credentials or session tokens, hidden from --debug output.
var sensitiveHeaders = []string{"Authorization", "X-Auth"}

func redactRequestLog(rl *resty.RequestLog) error {
	for _, h := range sensitiveHeaders {
		if rl.Header.Get(h) != "" {
			rl.Header.Set(h, redacted)
		}
	}
	return nil
}

// Login responses carry the session token in the body. Headers and bodies
// come from the server and are escaped like other output (keeping newlines).
func redactResponseLog(rl *resty.ResponseLog) error {
	if strings.HasPrefix(rl.Header.Get("Content-Type"), "application/jwt") {
		rl.Body = redacted
	} else {
		lines := strings.Split(rl.Body, "\n")
		for i, l := range lines {
			lines[i] = util.TerminalSafe(l)
		}
		rl.Body = strings.Join(lines, "\n")
	}
	// The value slices are shared with the response, do not modify them
	safe := make(http.Header, len(rl.Header))
	for k, vs := range rl.Header {
		safeVs := make([]string, len(vs))
		for i, v := range vs {
			safeVs[i] = util.TerminalSafe(v)
		}
		safe[util.TerminalSafe(k)] = safeVs
	}
	rl.Header = safe
	return nil
}

type discardLogger struct{}

func (discardLogger) Errorf(string, ...any) {}
func (discardLogger) Warnf(string, ...any)  {}
func (discardLogger) Debugf(string, ...any) {}

// terminalSafeLogger escapes the output of resty's debug logger. The response
// log hook covers headers and body, but resty formats the status line itself
// from the server-provided reason phrase.
type terminalSafeLogger struct {
	l *log.Logger
}

func newTerminalSafeLogger() *terminalSafeLogger {
	return &terminalSafeLogger{l: log.New(os.Stderr, "", log.Ldate|log.Lmicroseconds)}
}

// newDebugLogger is a variable so tests can observe that initREST installs
// the escaping logger.
var newDebugLogger = func() resty.Logger { return newTerminalSafeLogger() }

func (l *terminalSafeLogger) Errorf(format string, v ...any) { l.output("ERROR RESTY "+format, v...) }
func (l *terminalSafeLogger) Warnf(format string, v ...any)  { l.output("WARN RESTY "+format, v...) }
func (l *terminalSafeLogger) Debugf(format string, v ...any) { l.output("DEBUG RESTY "+format, v...) }

func (l *terminalSafeLogger) output(format string, v ...any) {
	msg := format
	if len(v) > 0 {
		msg = fmt.Sprintf(format, v...)
	}
	lines := strings.Split(msg, "\n")
	for i, line := range lines {
		// Keep tabs for indentation; a tab cannot send terminal commands.
		parts := strings.Split(line, "\t")
		for j, part := range parts {
			parts[j] = util.TerminalSafe(part)
		}
		lines[i] = strings.Join(parts, "\t")
	}
	l.l.Print(strings.Join(lines, "\n"))
}

// urlFor returns a versioned url
func (c *Client) urlFor(s string) string {
	if !strings.HasSuffix(c.rest.BaseURL, "/"+CurrentAPIVersion) {
		return fmt.Sprintf("%s/%s", CurrentAPIVersion, s)
	}
	return s
}

// Close closes the agent connection. It is safe to call more than once.
func (c *Client) Close() {
	if c.agentConn == nil {
		return
	}
	if err := c.agentConn.Close(); err != nil {
		Log.WithError(err).Error("failed to close agent connection")
	}
	c.agentConn = nil
	c.agentClient = nil
}

func openFederatedAuthURL(authURL string) {
	fmt.Printf("Attempting to open browser to URL: %s\n", util.TerminalSafe(authURL))
	fmt.Println("If the browser doesn't open, navigate to the URL manually")
	// The URL comes from the server. Only hand web URLs to the OS opener,
	// which would otherwise launch any registered protocol handler.
	if !isWebURL(authURL) {
		Log.Warning("not opening browser, the auth URL is not an http(s) URL")
		return
	}
	if err := open.Start(authURL); err != nil {
		Log.WithError(err).Warning("cannot open browser")
	}
}

func isWebURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

func getCurrentUsername() string {
	if name := os.Getenv("USER"); name != "" {
		return name
	}
	if name := os.Getenv("USERNAME"); name != "" {
		return name
	}
	if user, err := user.Current(); err == nil {
		return user.Username
	}
	return ""
}

func interactiveCredentialsPrompt(name, realm, credentialType, def string) ([]byte, error) {
	var ret []byte
	// name and realm come from the server
	prompt := fmt.Sprintf("Enter %s for %q (%s): ",
		capitalize(credentialType),
		name,
		util.TerminalSafe(realm),
	)
	if def != "" {
		prompt = fmt.Sprintf("Enter %s for %q (%s) [default: %s]: ",
			capitalize(credentialType),
			name,
			util.TerminalSafe(realm),
			util.TerminalSafe(def),
		)
	}
	ret = askPass(prompt)

	if ret == nil {
		// Fall back to terminal input
		rl, err := readline.New(prompt)
		if err != nil {
			fmt.Fprintf(os.Stderr, "WARNING: cannot do readline: %s\n", err)
			return []byte(def), nil
		}

		switch credentialType {
		case CredentialTypePassword:
			if ret, err = rl.ReadPassword(prompt); err == nil {
				return ret, nil
			}
			if errors.Is(err, readline.ErrInterrupt) {
				return nil, err
			}
			fmt.Fprintf(os.Stderr, "WARNING: cannot read password: %s\n", err)
		default:
			var line string
			if line, err = rl.Readline(); err != nil {
				if errors.Is(err, readline.ErrInterrupt) {
					return nil, err
				}
				fmt.Fprintf(os.Stderr, "WARNING: cannot read: %s\n", err)
			}
			ret = []byte(line)
		}
	}
	if len(ret) == 0 && def != "" {
		return []byte(def), nil
	}
	return ret, nil
}

// capitalize upper-cases the first letter of s.
func capitalize(s string) string {
	r, size := utf8.DecodeRuneInString(s)
	if r == utf8.RuneError {
		return s
	}
	return string(unicode.ToUpper(r)) + s[size:]
}

func askPass(prompt string) []byte {
	executable := os.Getenv("SSH_ASKPASS")
	if executable == "" {
		executable = "ssh-askpass"
	}
	bin, err := exec.LookPath(executable)
	if err != nil {
		return nil
	}
	proc := exec.CommandContext(context.Background(), bin, prompt) //nolint:gosec // SSH_ASKPASS is user configuration, as in OpenSSH
	out, err := proc.Output()
	if err != nil {
		return nil
	}
	return bytes.TrimSuffix(out, []byte("\n"))
}

func iterAgentKeys(agentClient agent.Agent, fn func(key ssh.PublicKey, comment string) error) error {
	keys, err := agentClient.List()
	if err != nil {
		return err
	}
	for _, key := range keys {
		tmp, err := ssh.ParsePublicKey(key.Marshal())
		if err != nil {
			Log.WithError(err).WithField("format", key.Format).Debug("skipping unsupported key on agent")
			continue
		}
		if err := fn(tmp, key.Comment); err != nil {
			return err
		}
	}
	return nil
}

func shallowCertChecker(cert *ssh.Certificate, authority ssh.PublicKey) bool {
	// from ssh.bytesForSigning()
	c2 := *cert
	c2.Signature = nil
	out := c2.Marshal()
	// Drop trailing signature length.
	bytesForSigning := out[:len(out)-4]

	if !bytes.Equal(cert.SignatureKey.Marshal(), authority.Marshal()) {
		return false
	}

	now := util.CertTimestamp(time.Now())
	if now < cert.ValidAfter {
		return false
	}
	if cert.ValidBefore != ssh.CertTimeInfinity && now >= cert.ValidBefore {
		return false
	}
	if err := cert.SignatureKey.Verify(bytesForSigning, cert.Signature); err != nil {
		return false
	}
	return true
}

func readMultipleLines(prompt string, cb func(l []byte) bool) error {
	rl, err := readline.New(prompt)
	if err != nil {
		return err
	}
	for {
		line, err := rl.ReadSlice()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		if !cb(line) {
			break
		}
	}
	return nil
}
