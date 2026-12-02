# Known issues

Issues that are known and not fixed yet, grouped by area. Each entry says
what the issue is, why it matters, and what a fix would look like.

## Security

### The secret file ships with the assets

The file holding the salt and the password-wrapped data key (DEK) is written
into the assets directory, so it is also part of `sserv-assets.tar.gz`.
Anyone who obtains the assets can run an offline attack on the password; the
password (32 characters minimum) and Argon2id are the only protection.

Possible fix: keep the secret file in the config volume instead, so that the
assets alone are useless.

### The secret file's name is not a secret

`SecF()` derives the file name from bytes embedded in the source, so the name
is the same for every deployment and can be computed by anyone. The
obfuscation only hides it from a casual look at the assets directory.

### The username is not checked

Login and password change accept any username; the password is the only
factor. The username field exists for a future multi-user setup.

### A failed password change logs the submitted username

The "no update to creds" error log includes the username in the clear.
Passwords are never logged in the clear.

## Availability

### Failed logins lock the server until restart

Failed logins and failed password changes are counted globally and the
counter is never reset. Once it reaches `--max_num_login_fails_allowed`
(default 100) every protected request is refused until the server is
restarted, so anyone who can reach the server can lock everyone out.

Possible fix: per-client backoff, or a counter that decays over time.

### Password hashing needs 8 GiB of memory per hash

Argon2id is configured with 8 GiB of memory. A login hashes once; a password
change hashes twice in a row (current and new password). On a host without
enough free memory this swaps heavily and can take minutes.

Possible fix: lower the parameters, e.g. to the 2 GiB option recommended by
RFC 9106, or make them configurable. Either invalidates existing secret
files.

### Password-change requests are not serialized

Login runs one hash at a time behind a mutex. The change-password handler
does not, so concurrent requests each allocate their own 8 GiB, without
needing a valid password.

Possible fix: take the same mutex in the change-password handler.

## Build and deployment

### Base images are not pinned

The Dockerfile uses `busybox` and `tianon/gosu` without a tag or digest, so
builds are not reproducible and pick up whatever those names point to at
build time. `gosu` runs as root in the entrypoint.

### The dev compose file mounts the assets read-only

`compose.dev.yaml` mounts the data container's volume with `ro`, while a
password change has to rewrite the secret file in that volume. Whether the
password change works in the dev setup has not been verified.

## Minor

- The help texts name the binaries `./secure_server` and `setup_tool`; the
  Dockerfile builds them as `sserv` and `configure_tool`.
- The login page hard-codes the 32 to 500 character range for new passwords.
  It does not follow `--min_new_pass_length` / `--max_new_pass_length`; the
  server still enforces the configured values.

## Not yet verified

These have not been exercised since the recent changes:

- Building and running through Docker and the compose files, including the
  stricter landing-path check in `compose.prod.yaml`.
- A successful password change, end to end.
- A login with `--log_encrypted_creds` enabled.
