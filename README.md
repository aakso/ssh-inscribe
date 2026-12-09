# ssh-inscribe - SSH CA Client/Server
Note: this software is in alpha phase. Commands and API can change.
Feedback would be appreciated.
<!-- TOC -->

- [ssh-inscribe - SSH CA Client/Server](#ssh-inscribe---ssh-ca-clientserver)
    - [Overview](#overview)
    - [Requirements](#requirements)
    - [Installation](#installation)
      - [Released version](#released-version)
      - [Development version](#development-version)
    - [Quick start (flat file authentication)](#quick-start-flat-file-authentication)
        - [Install and configure the server](#install-and-configure-the-server)
    - [Configure your hosts to trust the CA public key](#configure-your-hosts-to-trust-the-ca-public-key)
    - [Use the client](#use-the-client)
        - [Quick start](#quick-start)
        - [Certificate request commands](#certificate-request-commands)
    - [Advanced topics](#advanced-topics)
        - [LDAP](#ldap)
        - [OpenID Connect](#openid-connect)
        - [HSM](#hsm)
        - [Cryptography](#cryptography)
    - [Development](#development)

<!-- /TOC -->
## Overview
ssh-inscribe can help you to manage your secure access to your
organizations SSH hosts. It achieves this by leveraging [SSH User
Certificates](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.certkeys).

Client/Server model allows us to store the CA key on a secure host
while users request certificates with the client. In addition the CA
key signing can also be offloaded to a HSM.

Users authenticate against the server using some credentials. After
the user is known we can generate a certificate with very specific
options and principals.

## Requirements
For server you need:
- `ssh-agent` binary in PATH
- Some execution environment such as Systemd or Docker as the server does not support daemonization

For client you need:
- `ssh` binary in path to use the ssh subcommand
- `ssh-agent` running for convenient use

## Installation

### Released version
Prebuilt binaries and packages are available at
[project releases](https://github.com/aakso/ssh-inscribe/releases).

Downloads can be [verified](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds#verifying-an-artifact-attestation-for-binaries)
against GitHub artifact attestations.

apt and dnf/yum package repositories are available at
[Packagecloud](https://packagecloud.io/aakso/ssh-inscribe).

### Development version
Requires Go 1.26.4 or newer.
```
go install github.com/aakso/ssh-inscribe/...@latest
```
Builds made this way keep the agent socket in a private per-user directory
in the system temporary directory (`$TMPDIR/ssh-inscribe-<uid>/agent.sock`),
created at startup. Packages use `/var/lib/ssh-inscribe`. Use the packages
or set `agentSocket` for anything but testing.

## Quick start (flat file authentication)
The flat file backend is meant for testing and small setups. Use LDAP or
OpenID Connect in production.

### Install and configure the server
1. Install the software, single binary `ssh-inscribe`
2. Generate default configuration file: `mkdir ~/.ssh_inscribe &&
   ssh-inscribe defaults > ~/.ssh_inscribe/config.yaml`
3. Edit `~/.ssh_inscribe/auth_users.yaml` example:
```
users:
- name: testuser
  # password hash. use "ssh-inscribe crypt" to generate (reads stdin when it is not a terminal)
  password: $2a$10$75.sk/zr/Rg3SUVpkg2wy.6D6Y1PvBs73OUHJWVqoW5KsSeSxN0Be # test
  principals: 
  - testPrincipal
  criticalOptions: {}
  extensions:
    permit-pty: ""
    permit-user-rc: ""
    permit-agent-forwarding: ""
    permit-X11-forwarding: ""
```
4. Edit other options in `~/.ssh_inscribe/config.yaml` (you should set
   `TLSCertFile` and `TLSKeyFile` at least). Set
   `certSigningKeyFingerprint` to the SHA256 fingerprint of your CA key so
   that no other key can be loaded as the signing key, and limit who may
   upload the CA key with `caAdminPrincipals` (see below).
5. Start the server `ssh-inscribe server`
6. Use the client to add a CA signing key:
```
sshi --url <server url> ca add <keyfile>
```
alternatively you can use OpenSSH `ssh-add` command locally on the server:
```
SSH_AUTH_SOCK=<path to auth sock> ssh-add <keyfile>
```
The key can be uploaded whenever none is loaded, e.g. after a restart. By
default any user who can log in may upload it; restrict this to logins that
have a matching principal (glob patterns):
```
server:
  caAdminPrincipals:
  - my.company.example.com-ca-admins
```
Every principal of the login counts, including the user name principal and
fixed `principals`. Use a name users cannot have, e.g. a group principal
with a `principalTemplate` prefix as in the LDAP example below.
## Configure your hosts to trust the CA public key
There are many guides to this available in the web but the easiest way
is to use the `authorized_keys` file. Just put following in it:
```
cert-authority,principals="testPrincipal" <your CA Public Key>
```
It is also possible to configure global trust in your `sshd_config`.
Refer to `sshd_options` man page and look for `TrustedUserCAKeys` and
`AuthorizedPrincipalsFile` options.

Always restrict which principals are accepted (`principals=` or
`AuthorizedPrincipalsFile`). Before OpenSSH 10.3, `authorized_keys` split
certificate principals on commas when matching a `principals=` option
(CVE-2026-35414), so the server never issues principals that contain commas or
control characters: they are dropped from the certificate and a warning is
logged.

Certificates are valid from one minute before they are issued, so hosts whose
clock is slightly behind accept them. Set `certBackdate` (`0` to disable) to
change this; the expiry time is not affected.

## Use the client
Recommended way to use the client is to have `ssh-agent` running.
However keyfiles are also supported. Most options are also settable as
environment variables. Check `sshi --help` and `sshi req --help` for up
to date list.

You should at least set `SSH_INSCRIBE_URL` in your profile so you can
omit the --url flag.

### Quick start
The most simple way to use the client is to use the ssh subcommand.
This generates a temporary key and requests a certificate for it.
After this invokes the `ssh` command. All the flags and arguments are
passed thru. If `ssh-agent` is unavailable, an internal agent is
started for the duration of the session. Example:
```
# Assumes SSH_INSCRIBE_URL is set
sshi ssh <hostname> -l <username>
```

### Certificate request commands
#### Generate temporary key, request certificate for it and place it on the `ssh-agent`
```
sshi req --url <url to server> --generate
```
#### Request certificate for an existing key and place it on the `ssh-agent`
```
sshi req --url <url to server> --identity /path/to/identity/file
```
#### Request certificate for an existing key and write it to `<identity file>-cert.pub`
```
sshi req --url <url to server> --identity /path/to/identity/file --write
```
#### Generate temporary key, request certificate for it and write keys and cert to `<identity file>`
```
sshi req --url <url to server> --identity /path/to/identity/file --write --generate
```
You should now have three files:
* `/path/to/identity/file`
* `/path/to/identity/file.pub`
* `/path/to/identity/file-cert.pub`

#### Clear certificates and keys managed by `sshi` on the `ssh-agent`
```
sshi req --url <url to server> --clear
```

## Advanced topics
### LDAP
Here is an example configuration of a Directory Server Integration
```
mycompanyldapconfig:
  name: my.company.example.com
  realm: My Company Ltd
  serverUrl: ldaps://ad.my.company.example.com:636          # LDAP over TLS. For StartTLS use ldap://host:389/?startTLS=true (any value enables it)
  timeout: 5                                                # Connect and search timeout
  insecure: false                                           # Disables certificate validation on LDAP bind
  userBindDN: '{{.UserName}}@my.company.example.com'        # Template for binding. This example is for Microsoft AD
  userSearchBase: dc=my,dc=company,dc=example,dc=com
  userSearchFilter: (&(objectClass=user)(sAMAccountName={{.UserName}})) # For Microsoft AD
  addPrincipalsFromGroups: true                             # Add matching groups as SSH Cert Principals
  groupSearchBase: dc=my,dc=company,dc=example,dc=com
  groupSearchFilter: (&(objectClass=group)(member:1.2.840.113556.1.4.1941:={{.User.DN}})) # Recursive group search
  subjectNameTemplate: '{{.User.displayName}}'              # How to display user name in KeyId in the SSH Cert
  principalTemplate: 'my.company.example.com-{{.Group.cn}}' # How to display group based Principals in the SSH Cert
  userNamePrincipal: true                                   # Add the user name as a principal
  userNamePrincipalAttribute: sAMAccountName                # Take that principal from this attribute of the user entry instead of the name as typed
  verifyBoundIdentity: true                                 # Check that the user entry found is the one that was bound as (WhoAmI)
  # Add these Cert options to every successful authentication
  principals: []
  criticalOptions: {}
  extensions:
    permit-pty: ""
    permit-user-rc: ""
    permit-agent-forwarding: ""
    permit-X11-forwarding: ""
server:
  listen: :8540
  TLSCertFile: server_cert.pem # x509 certificate for HTTPS
  TLSKeyFile: server_key.pem
  authBackends:
  - type: authldap
    config: mycompanyldapconfig # Refer authldap config section
  maxCertLifetime: 24h
  defaultCertLifetime: 1h
```
Values substituted into `userSearchFilter` and `groupSearchFilter`
(`{{.UserName}}`, `{{.User.*}}`) are escaped for LDAP filters automatically.
Empty passwords are always refused.

`userNamePrincipalAttribute` is empty by default, which uses the user name
as typed at login. Directories match names case-insensitively and AD
accepts several name forms, so setting it (e.g. `sAMAccountName` or `uid`)
gives the canonical name. The attribute must have exactly one value and be
a user attribute (operational attributes such as `entryUUID` are not
returned).

With `verifyBoundIdentity` (the default) the backend asks the directory who
it is bound as (RFC 4532 WhoAmI) and refuses the login unless that is the
user entry found by `userSearchFilter`: the DN is compared for OpenLDAP and
389 DS, the account name with `sAMAccountName` for Microsoft AD. For AD the
domain part of the answer is not checked; in a forest with several domains,
limit `userSearchBase` to the domain users bind to. Set it to `false` only for
directories that do not support WhoAmI.

Now here is an example session using the above configuration (ssh-agent is running):
```
mylaptop:~ aakso$ export SSH_INSCRIBE_URL=https://localhost:8540
mylaptop:~ aakso$ sshi ssh devbox.my.company.example.com
Enter Username for "my.company.example.com" (My Company Ltd): aakso
Enter Password for "my.company.example.com" (My Company Ltd):
CERT DETAILS:
         Fingerprint: SHA256:KUJHQ00IzkEmhH10HO3E7rddgARypH1pJgRH0ODbOHs (49:76:13:e4:08:ba:69:96:78:7a:99:9f:96:8d:90:86)
      CA Fingerprint: SHA256:VNyotPgHDkgsjEH7MhaTQrYTGe9mgIeMZxm5pS6uap0 (94:47:ae:2e:95:87:23:e1:45:fb:af:f8:26:43:91:ee)
               KeyId: subject="Anton Aksola" audit_id="WzaCsfQtrW8gEVEqTODJMqQ6jHnbmIya" via="my.company.example.com"
          Valid from: 1970-01-01 02:00:00 +0200 EET
            Valid to: 2017-04-06 09:35:12 +0300 EEST (expires in 59m59.25427059s)
          Principals:
                      my.company.example.com-SEC_DEVELOPER
                      my.company.example.com-SEC_PRODUCTION_SYSTEM_X
    Critical Options:
          Extensions:
                      permit-X11-forwarding
                      permit-agent-forwarding
                      permit-pty
                      permit-user-rc
Last login: Thu Apr  5 04:55:10 2017 from somewhere.at.my.company.example.com
[aakso@devbox ~]$
```
By using `ssh-agent` subsequent login happens without user/pass prompt until the cert is expired:
```
mylaptop:~ aakso$ sshi ssh devbox.my.company.example.com
Last login: Thu Apr  6 05:35:15 2017 from somewhere.at.my.company.example.com
[aakso@devbox ~]$
```


### OpenID Connect
The client opens the identity provider login page in a browser and polls the
server until the login completes. Register `redirectURL` (pointing to
`/v1/auth_callback/<name>` on the server) with the identity provider.
```
mycompanyoidc:
  name: sso
  realm: My Company SSO
  providerURL: https://idp.example.com/            # OIDC issuer, used for discovery
  clientID: ssh-inscribe
  clientSecret: <secret>
  redirectURL: https://ssh-ca.example.com:8540/v1/auth_callback/sso
  scopes: [openid, email, profile, groups]
  valueMappings:
    subjectNameField: name
    subjectNameTemplate: '{{.}}'
    principalsField: groups                        # string or list claim
    principalTemplate: 'sso-{{.}}'
  # When the email claim is mapped, email_verified must be true
  requireVerifiedEmail: true
  principals: []
  criticalOptions: {}
  extensions:
    permit-pty: ""
server:
  authBackends:
  - type: authoidc
    config: mycompanyoidc
```
The flow uses PKCE and a nonce. Principals from the identity provider that
contain commas or control characters are dropped. See `TODO.md` for open
items to address before relying on OIDC in production.

### HSM
TODO

### Cryptography
ssh-inscribe issues SSH certificates, so the key policy it enforces is
deliberately narrower than what OpenSSH accepts.

**User keys.** DSA user keys are refused (OpenSSH 10.0 removed DSA) and RSA
keys must be at least 2048 bits, which is stricter than sshd's
`RequiredRSASize` default of 1024. Ed25519, ECDSA (P-256, P-384, P-521) and
FIDO (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) keys
are accepted, and so is any other key type the `golang.org/x/crypto/ssh` build
in use can parse. The checks run when a certificate is requested:
certificates already issued keep working until they expire, while a DSA or
sub-2048-bit RSA key is refused on its next request.

Set `allowedKeyTypes` in the server configuration to accept only selected
types:
```
server:
  allowedKeyTypes:
  - ecdsa-sha2-nistp384
  - ecdsa-sha2-nistp521
  - ssh-rsa
```
Entries are the key type names as they appear in `authorized_keys`, compared
exactly: `ssh-rsa`, not `rsa` or `rsa-sha2-256`. The server warns at startup
about common mistakes of that kind, but an arbitrary typo silently matches no
key, and the list cannot set key sizes: allowing `ssh-rsa` permits any RSA key
of 2048 bits or more, which is weaker than a CNSA 1.0 baseline (RSA >= 3072).
The list only narrows the policy; it cannot re-enable DSA or small RSA keys,
and an empty list accepts every type that is not denied in code.

**Certificate signatures.** With an RSA CA key, certificates are signed with
`rsa-sha2-256` by default; `sshi --signing-option rsa-sha2-512` selects SHA-512.
SHA-1 signatures (`--signing-option ssh-rsa` / `signing_option=ssh-rsa`) are
refused unless `allowSHA1Signatures: true` is set, which only helps hosts older
than OpenSSH 8.2 (later versions reject SHA-1 CA signatures by default). With a
non-RSA CA key the CA key's own algorithm is always used: an RSA signing option
is logged and ignored, while an unrecognized value is rejected.

**CA key.** ECDSA P-384 is the recommended key type for a new CA:
```
ssh-keygen -t ecdsa -b 384 -f ca_key
```
It is accepted by every host running OpenSSH 5.7 or later, works with
practically every PKCS#11 HSM, provides the 192-bit security level that current
guidance recommends for long-lived CA keys, and is also the type `sshi` uses
for its ad-hoc user keys.

Ed25519 (`ssh-keygen -t ed25519 -f ca_key`) is fully supported and is a good
choice when the CA key lives in a software key file: EdDSA derives its
signature nonces deterministically, so a weak random source cannot leak the CA
key, and its keys and certificates are smaller. Prefer P-384 over Ed25519 when
the key lives in an HSM or smart card: `ssh-agent` loads Ed25519 keys from
PKCS#11 tokens only since OpenSSH 10.1 (PIN handling was fixed in 10.3), it
needs PKCS#11 v3 token support, and many tokens, including Nitrokey HSM 2 and
FIPS-mode cloud HSMs, do not support Ed25519 at all.

RSA CA keys also work; hosts need OpenSSH 7.2 or later for SHA-2 CA
signatures. RSA below 3072 bits logs a warning and below 2048 bits is refused,
as are DSA CA keys. Always set `certSigningKeyFingerprint` so that only that
key can be loaded. The CA key type does not restrict user key types, and
changing it means a new CA key: let hosts trust both public keys until
certificates from the old one have expired.

**OpenSSH defaults.** In December 2026 the OpenSSH development tree switched
the `ssh-keygen` default from Ed25519 to ECDSA P-384; no release contains it
yet (10.6p2 is the latest). `sshi` follows that default for its ad-hoc keys:
`--keytype ecdsa`, 384 bits. Existing Ed25519 keys keep working and need no
rotation; use `--keytype ed25519` if the hosts you reach restrict
`PubkeyAcceptedAlgorithms` to Ed25519. If you set `SSH_INSCRIBE_GENKEY_SIZE`
for RSA before 0.14.0, set `SSH_INSCRIBE_GENKEY_TYPE=rsa` as well.

**Post-quantum.** What can be certified depends on the
`golang.org/x/crypto/ssh` build. This release pins v0.58.0 and, built with Go
1.27, parses the plain ML-DSA key types (`ssh-mldsa-44/65/87`); certificates
for them use the `ssh-mldsa-*-cert-v01@golang.org` types, which only Go
implementations understand, so OpenSSH hosts cannot use them. OpenSSH's
composite `ssh-mldsa44-ed25519`, which OpenSSH 10.6 accepts, needs
`x/crypto` v0.60.0; `ssh-mldsa87-p384` is not in the library yet. See
`TODO.md`.

Client and server are protected in transit independently of certificate
algorithms: a direct HTTPS connection negotiates TLS 1.3 with Go's
`X25519MLKEM768` hybrid key exchange (unless a TLS terminating proxy sits in
front), so credentials and uploaded CA keys are not exposed to
harvest-now-decrypt-later. SSH sessions to hosts use OpenSSH's own post-quantum
key exchange.

## Development
`make check` runs formatting checks, lint (also for Windows), tests and
govulncheck, the same as CI. Tests need `ssh-agent` in `PATH`. See
[AGENTS.md](AGENTS.md) for architecture notes, security invariants and
conventions, and [TODO.md](TODO.md) for open work.