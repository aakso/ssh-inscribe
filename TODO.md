# TODO

Follow-ups from the 2026 security review and maintenance pass. Items marked
**breaking** change behaviour for existing deployments and were deliberately
left out of the maintenance branch.

## Security

### Require caAdminPrincipals (breaking)

`caAdminPrincipals` limits CA key uploads (`POST /v1/ca`,
`/v1/ca/response`) to logins with a matching principal. When it is unset,
any completed login may still upload a key while none is loaded (a warning
is logged at startup unless `certSigningKeyFingerprint` is set). Consider
disabling API upload when the list is unset.

### LDAP: default for userNamePrincipalAttribute (breaking)

`userNamePrincipalAttribute` is empty by default, so the username principal
is still the name as typed. Consider a default (e.g. `sAMAccountName`, to go
with the AD oriented defaults) once deployments have set it explicitly.

### LDAP: check the AD domain in verifyBoundIdentity

AD answers WhoAmI with `u:DOMAIN\name`; only `name` is compared with the
`sAMAccountName` of the found entry. In a forest with several domains, a
UPN bind to `CHILD\alice` and a search that finds `ROOT\alice` pass the
check. Compare the domain too, e.g. with the constructed `msDS-PrincipalName`
attribute or the `crossRef` (`nETBIOSName`, `nCName`) of the domain; needs
a real AD to verify.

### Before rolling out OIDC

- **Authorization request forwarding.** Anyone can start a flow and send the
  resulting identity provider URL to a victim. If the victim logs in, the
  victim's identity completes the attacker's pending login (PKCE and nonce do
  not help, the attacker holds both). Fix before production use, e.g. with an
  RFC 8252 loopback redirect handled by `sshi` (the code never reaches a
  browser of another person), or a confirmation page that shows a code also
  printed by the CLI.
- **MFA chaining.** Chained logins (`--login a,b`) are not required to be the
  same person; principals are the union of all links. Decide whether the
  second factor must match the first identity (e.g. compare a claim with the
  LDAP entry).
- **Multiple servers.** Pending OIDC logins are kept in memory. Instances
  behind SRV records need a shared `tokenSigningKey` and the client must keep
  talking to the same instance (it does today).
- **Identity provider specifics.** `requireVerifiedEmail` defaults to true and
  only applies when the `email` claim is mapped. Providers that do not emit
  `email_verified` (e.g. Entra ID) should map a stable, non user-editable
  claim instead of turning the check off.

### Rate limiting

There is no rate limiting on `/v1/auth/*`: LDAP password guessing (and
directory account lockouts as a side effect) and flooding pending OIDC logins
(`maxPendingAuthAttempts`) are only bounded by the network. Add per-client
limits or document a reverse proxy setup.

### Smaller items

- authldap: any `startTLS` value in `serverURL` enables StartTLS, including
  `false` (a warning is logged).
- Non-packaged builds: if a temporary-directory cleaner removes
  `$TMPDIR/ssh-inscribe-<uid>` while the server runs, `ssh-agent` cannot
  start again until the server restarts. Create the directory when starting
  the agent.
- `sshi req --clear` (the client's Logout path) only removes certificates for
  the configured key type, so certificates for keys of a previous default type
  (RSA before 0.14.0) stay on the agent until they expire. Decide whether
  cleanup should ignore the key type (it would also remove manually added
  certificates signed by the same CA).
- Release workflow: the tag job pipes goreleaser's install script to `bash`,
  uses an unpinned `golang:` image and runs an unpinned `gem install`; pin
  them or move the extra tooling out of the write-permission job.

## Packaging (breaking for custom paths)

- Offer stricter systemd sandboxing as a documented drop-in:
  `ProtectSystem=strict`, `ReadWritePaths=/var/lib/ssh-inscribe`,
  `ProtectHome=yes`, `PrivateTmp=yes`, `RestrictAddressFamilies=AF_UNIX
  AF_INET AF_INET6`. It breaks agent sockets or configuration outside the
  default paths, so it cannot be the default. `PrivateDevices=` and
  `ProtectClock=` imply a device allow-list; with a USB HSM add an explicit
  `DeviceAllow=` for the token (or use it through pcscd).
- New installs create `/etc/ssh-inscribe/server_config.yaml` as `0640
  root:sshi`. Existing installs keep their permissions (previously `0644`);
  tighten them by hand or in a future post-install script.

## Dependencies

- Post-quantum certificates: `golang.org/x/crypto` v0.58 with Go 1.27 parses
  the plain ML-DSA types (`ssh-mldsa-44/65/87`), and ssh-inscribe certifies
  them with the Go-only `ssh-mldsa-*-cert-v01@golang.org` type, which OpenSSH
  hosts cannot use. OpenSSH's composite `ssh-mldsa44-ed25519`, which OpenSSH
  10.6 accepts, needs `x/crypto` v0.60.0; `ssh-mldsa87-p384` is not in the
  library yet (golang/go#83733). Upgrade and document the composite when it is
  adopted; the deny-list lets unknown types through by design.
- `github.com/gobwas/glob`: v1 is a rewrite of the matcher that filters
  certificate principals. Evaluate (differential tests against v0.2.3) before
  upgrading.
- `github.com/labstack/echo/v4` -> v5 when v4 support ends.
- `scripts/vuln.sh` accepts GO-2026-6872 and GO-2026-6875 for echo/v4. They
  are fixed in v4.16.3, which is in use, but the Go vulnerability database
  has no fixed version for the v4 module and reports every release
  (golang/vulndb#6919, #6998). Drop the wrapper and run govulncheck directly
  once the database is corrected.
- `github.com/sirupsen/logrus` (maintenance mode) -> `log/slog`.
- Unmaintained but working: `mitchellh/copystructure` (archived),
  `skratchdot/open-golang`, `chzyer/readline`, `ScaleFT/sshkeys`.
- YAML v3 migration (PR #57) changes parsing semantics; needs care.

## Test coverage

A dedicated pass to broaden coverage is warranted (55 % of statements after
the maintenance pass). Gaps, roughly by risk:

- `internal/auth`: `AuthContext` chain semantics (principals, removal,
  option merging, validity) are only covered indirectly.
- `internal/server/signapi`: login chaining (`MaxAuthContextChainLength`),
  federated login redirects and the callback handler.
- `internal/keysigner`: the PKCS#11 tests skip unless `TEST_SMARTCARD_ID`
  and `TEST_SMARTCARD_PIN` are set; run them against SoftHSM in CI. Worker
  recovery logic.
- `internal/ui`: federated login polling, CA challenge flow, Windows agent
  workaround.
- `cmd/sshi`: flag and environment handling, `ignoreFlagsAfter`,
  `sshKnownHostnames`.
- `internal/config` and `internal/logging`: section merging, package
  levels, syslog URL parsing.
- Fuzz tests: LDAP filter escaping, principal filter globs, certificate
  parsing on the client.
- `make test-ldap` covers OpenLDAP 2.4.57 and 389 DS with an ACL that lets
  authenticated users read the directory; Microsoft AD (recursive group
  matching rule, UPN binds, the `u:DOMAIN\name` WhoAmI answer checked by
  `verifyBoundIdentity`) is not covered.
