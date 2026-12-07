package signapi

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/ssh"

	"github.com/aakso/ssh-inscribe/internal/auth"
	"github.com/aakso/ssh-inscribe/internal/auth/authz/authzfilter"
	"github.com/aakso/ssh-inscribe/internal/util"
)

const minimumPrincipalsBatchSize = 10

func (sa *SignAPI) HandleSign(c echo.Context) error {
	var actx *auth.AuthContext
	if token, _ := c.Get("user").(*jwt.Token); token != nil {
		if claims, _ := token.Claims.(*SignClaim); claims != nil {
			actx = claims.AuthContext
		}
	}
	if actx == nil {
		return errors.New("no auth context")
	}
	log := Log.WithField("audit_id", actx.GetAuthMeta()[auth.MetaAuditID])

	if !actx.IsValid() {
		return echo.NewHTTPError(http.StatusBadRequest, "auth context is not valid")
	}

	// User requests to filter principals
	principalsInclude := c.QueryParam("include_principals")
	principalsExclude := c.QueryParam("exclude_principals")
	if principalsInclude != "" || principalsExclude != "" {
		// Special use case for authzfilter
		var authz auth.Authorizer
		authz, err := authzfilter.NewPrincipalFilter(authzfilter.PrincipalFilterConfig{
			FilterIncludePrincipalsGlob: principalsInclude,
			FilterExcludePrincipalsGlob: principalsExclude,
		})
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, fmt.Errorf("cannot parse principal filter: %w", err))
		}
		ctx, ok := authz.Authorize(actx)
		if !ok {
			log.Error("user requested principal filter failed, this should not happen")
			return echo.ErrUnauthorized
		}
		actx = ctx
	}

	body, err := io.ReadAll(c.Request().Body)
	if err != nil {
		err = fmt.Errorf("cannot read public key: %w", err)
		return echo.NewHTTPError(http.StatusBadRequest, err.Error())
	}
	pubKey, _, _, _, err := ssh.ParseAuthorizedKey(body)
	if err != nil {
		if keyType := keyTypeHint(body); keyType != "" {
			err = fmt.Errorf("unsupported or malformed public key of type %q: %w", keyType, err)
		} else {
			err = fmt.Errorf("cannot parse public key: %w", err)
		}
		return echo.NewHTTPError(http.StatusBadRequest, err.Error())
	}
	if _, ok := pubKey.(*ssh.Certificate); ok {
		return echo.NewHTTPError(http.StatusBadRequest, "a plain public key is required, not a certificate")
	}
	if err := auth.CheckUserPublicKey(pubKey, sa.policy.AllowedKeyTypes); err != nil {
		log.WithField("pubkey_type", pubKey.Type()).
			WithField("pubkey_fp", ssh.FingerprintSHA256(pubKey)).
			WithField("pubkey_rsa_bits", rsaBits(pubKey)).
			Warn("refusing to issue a certificate for a user key that the policy does not allow")
		return echo.NewHTTPError(http.StatusBadRequest, err.Error())
	}

	// sshd principals= options split certificate principals on commas, so
	// such a principal could grant access as several others.
	if _, unsafe := auth.SplitUnsafePrincipals(actx.GetPrincipals()); len(unsafe) > 0 {
		for _, p := range unsafe {
			log.WithField("principal", p).
				Warn("dropping unsafe principal: empty or contains a comma or control character")
		}
		actx = &auth.AuthContext{
			Status:           auth.StatusCompleted,
			Parent:           actx,
			RemovePrincipals: unsafe,
		}
	}

	// OpenSSH treats a certificate without principals as valid for any
	// principal in some configurations, so never issue one.
	if len(actx.GetPrincipals()) == 0 {
		log.Warn("refusing to issue a certificate without principals")
		return echo.NewHTTPError(http.StatusForbidden, "no principals available for the certificate")
	}

	now := time.Now()
	validAfter := now.Add(-sa.certBackdate)
	validBefore := now.Add(sa.defaultCertLife)

	// Validity
	if exp := c.QueryParam("expires"); exp != "" {
		validBefore, err = time.Parse(time.RFC3339, exp)
		if err != nil {
			err = fmt.Errorf("invalid expires: %w", err)
			return echo.NewHTTPError(http.StatusBadRequest, err.Error())
		}
		if time.Until(validBefore) > sa.maxCertLife {
			return echo.NewHTTPError(http.StatusBadRequest, fmt.Errorf("maximum lifetime is %s", sa.maxCertLife).Error())
		}
	}

	// Max principals per certificate
	var maxPrincipalsPerCertificate int64
	if sval := c.QueryParam("max_principals_per_certificate"); sval != "" {
		maxPrincipalsPerCertificate, err = strconv.ParseInt(sval, 10, 64)
		if err != nil {
			err = fmt.Errorf("invalid max_principals_per_certificate: %w", err)
			return echo.NewHTTPError(http.StatusBadRequest, err.Error())
		}
		if maxPrincipalsPerCertificate < minimumPrincipalsBatchSize {
			return echo.NewHTTPError(http.StatusBadRequest,
				fmt.Errorf("minimum value for max_principals_per_certificate is %d", minimumPrincipalsBatchSize))
		}
	}

	// No certificate holds more principals than this anyway; the limit keeps
	// the conversion to int safe on 32-bit platforms.
	maxPrincipalsPerCertificate = min(maxPrincipalsPerCertificate, math.MaxInt32)
	certs := auth.MakeCertificates(pubKey, actx, validAfter, validBefore, int(maxPrincipalsPerCertificate))

	// Signing option
	caKey, err := sa.signer.GetPublicKey()
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, fmt.Errorf("cannot determine signing key: %w", err).Error())
	}
	algo, err := signingAlgorithm(log, c.QueryParam("signing_option"), caKey, sa.policy.AllowSHA1Signatures)
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, err.Error())
	}
	// The algorithm resolved above is checked against what the signer actually
	// produced: an empty algorithm means "the key's own algorithm", which is
	// SHA-1 for an RSA key, and the CA key itself could have changed between
	// reading it and signing.
	expectedFormat := util.SignatureFormatFromSigningOptionAndCA(c.QueryParam("signing_option"), caKey)

	var marshaledCerts []byte
	for _, cert := range certs {
		if err := sa.signer.SignCertificate(cert, algo); err != nil {
			err = fmt.Errorf("cannot sign: %w", err)
			return echo.NewHTTPError(http.StatusInternalServerError, err.Error())
		}
		if cert.Signature.Format != expectedFormat ||
			(cert.Signature.Format == ssh.KeyAlgoRSA && !sa.policy.AllowSHA1Signatures) {
			log.WithField("signature_format", cert.Signature.Format).
				WithField("expected_signature_format", expectedFormat).
				WithField("ca_key_type", caKey.Type()).
				Error("refusing to return a certificate signed with an unexpected algorithm")
			return echo.NewHTTPError(http.StatusInternalServerError, "cannot sign: unexpected certificate signature algorithm")
		}
		log.
			WithField("key_id", cert.KeyId).
			WithField("principals", cert.ValidPrincipals).
			WithField("critical_options", cert.CriticalOptions).
			WithField("extensions", cert.Extensions).
			WithField("not_before", util.CertTime(cert.ValidAfter)).
			WithField("expires", util.CertTime(cert.ValidBefore)).
			WithField("pubkey_type", pubKey.Type()).
			WithField("pubkey_fp", ssh.FingerprintSHA256(pubKey)).
			WithField("pubkey_fp_md5", ssh.FingerprintLegacyMD5(pubKey)).
			WithField("signature_format", cert.Signature.Format).
			Info("issued certificate")
		marshaledCerts = append(marshaledCerts, ssh.MarshalAuthorizedKey(cert)...)
	}
	return c.Blob(http.StatusOK, "text/plain", marshaledCerts)
}

// signingAlgorithm maps the client's signing_option to the signature algorithm
// for the CA key. An empty algorithm means the signer uses the key's own
// algorithm, which is the only possibility for a non-RSA CA key: the agent
// would otherwise be asked for an RSA signature by an ECDSA or Ed25519 key.
func signingAlgorithm(log *logrus.Entry, opt string, ca ssh.PublicKey, allowSHA1 bool) (string, error) {
	switch opt {
	case "", ssh.KeyAlgoRSA, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512:
	default:
		return "", errors.New("invalid signing_option")
	}
	if ca.Type() != ssh.KeyAlgoRSA {
		if opt != "" {
			log.WithField("signing_option", opt).
				WithField("ca_key_type", ca.Type()).
				Warn("signing_option only applies to an RSA CA key, signing with the CA key's own algorithm")
		}
		return "", nil
	}
	if opt == "" {
		return util.DefaultRSAKeyAlgorithm, nil
	}
	if opt == ssh.KeyAlgoRSA && !allowSHA1 {
		return "", errors.New("ssh-rsa (SHA-1) certificate signatures are disabled on this server")
	}
	return opt, nil
}

// rsaBits returns the RSA key size for logging, or 0 for other key types.
func rsaBits(key ssh.PublicKey) int {
	bits, _ := util.RSAKeyBits(key)
	return bits
}

// keyTypeHint returns the key type token of an authorized_keys style line, or
// "" when the body does not look like one. It is only used to make parse
// errors readable for key types this build does not support, such as
// post-quantum keys.
func keyTypeHint(body []byte) string {
	head := body
	if len(head) > 256 {
		head = head[:256]
	}
	firstLine, _, _ := bytes.Cut(head, []byte("\n"))
	fields := bytes.Fields(firstLine)
	// A key line has at least a type and key material; a single token is not
	// worth naming in the error.
	if len(fields) < 2 || len(fields[0]) > 64 {
		return ""
	}
	for _, b := range fields[0] {
		if (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '-' && b != '@' && b != '.' {
			return ""
		}
	}
	return string(fields[0])
}
