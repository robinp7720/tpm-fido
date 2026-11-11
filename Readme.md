# tpm-fido

tpm-fido implements FIDO2 passkeys and U2F security keys for Linux that protects the token keys by using your system's TPM. tpm-fido uses Linux's [uhid](https://github.com/psanford/uhid) facility to emulate a USB HID device so that it is properly detected by browsers.

##  Implementation details

tpm-fido uses the TPM 2.0 API. The overall design is as follows:

On registration tpm-fido generates a new P256 primary key under the Owner hierarchy on the TPM. To ensure that the key is unique per site and registration, tpm-fido generates a random 20 byte seed for each registration. The primary key template is populated with unique values from a sha256 hkdf of the 20 byte random seed and the application parameter provided by the browser.

A signing child key is then generated from that primary key. The key handle returned to the caller is a concatenation of the child key's public and private key handles and the 20 byte seed.

On an authentication request, tpm-fido will attempt to load the primary key by initializing the hkdf in the same manner as above. It will then attempt to load the child key from the provided key handle. Any incorrect values or values created by a different TPM will fail to load.

## Status

This fork supports CTAP2.0 discoverable credentials, ES256, packed self
attestation, account selection through `getNextAssertion`, and Linux session
verification through polkit. Existing U2F credential handles remain compatible.

GitHub's **Passkeys** flow requires FIDO2 and user verification. The old U2F-only
implementation could only satisfy its **Security keys / two-factor
authentication** flow. Selecting a passkey now opens your desktop authentication
prompt by default. Password or fingerprint availability follows your system's polkit/PAM
configuration. By default each operation requires fresh verification; login to the desktop
alone is not treated as proof of user presence.

This is a software authenticator with TPM-protected keys, not a FIDO-certified
hardware security key. Sites requiring trusted hardware attestation may reject
it. CTAP2.1 credential-management, client PIN, PRF/hmac-secret, and remote reset
are not implemented or advertised; reset requests are denied. `maxMsgSize` is
1024 bytes so clients split credential lists into batches that fit Linux UHID's
bounded event queue. Larger transport messages are reassembled with sequence
and timeout checks, but unpaced bursts beyond the kernel queue can be dropped
by UHID.

The desktop session and daemon enforce verification in software. A compromised
user session with direct TPM access is outside that verification boundary;
the TPM does not itself enforce a fingerprint/password policy on these keys.

## Building

```
# Go 1.24 or newer, in the root directory:
go build
```

## Running

In order to run `tpm-fido` you will need permission to access `/dev/tpmrm0`. On Ubuntu and Arch, you can add your user to the `tss` group.

Your user also needs permission to access `/dev/uhid` so that `tpm-fido` can appear to be a USB device.
I use the following udev rule to set the appropriate `uhid` permissions:

```
KERNEL=="uhid", SUBSYSTEM=="misc", GROUP="SOME_UHID_GROUP_MY_USER_BELONGS_TO", MODE="0660"
```

To ensure the above udev rule gets triggered, I also add the `uhid` module to `/etc/modules-load.d/uhid.conf` so that it loads at boot.

Install the polkit action once (the daemon itself still runs as your user):

```sh
sudo install -m 0644 packaging/io.github.psanford.tpm-fido.policy /usr/share/polkit-1/actions/
```

A desktop polkit authentication agent must be running. The policy requires
`auth_self` for the active local session, with no cached authorization. Do not
add a rule that grants this action automatically: the daemon rejects a
noninteractive grant because it cannot establish fresh user verification.
U2F user-presence requests also use this prompt, with polling responses while
verification is pending. Silent U2F checks do not prompt or claim presence.

To run:

```
# as a user that has permission to read and write to /dev/tpmrm0:
./tpm-fido
```
Note: do not run with `sudo` or as root, as it will not work.

## Optional automatic approval

Run `tpm-fido --insecure-auto-approve` to skip all password, PIN, fingerprint,
and confirmation prompts from the authenticator. This applies to FIDO2 and U2F,
including browser key selection. Existing credentials remain usable.

This mode asserts user presence and verification to browsers **without actually
checking either**, retaining compatibility with sites that require UV. It does
not provide FIDO user verification: any process with access to the authenticator
can request signatures without human approval. TPM protection of key material
still applies. Browser/site dialogs are controlled by the browser/site.
Remove the flag and restart to restore polkit verification. Polkit is not used
in automatic mode.

## Dependencies

Runtime: Linux UHID, a TPM 2.0 device, `pkcheck`, polkit, and a desktop
polkit authentication agent (the last three are only needed in the default
verification mode). No separate authenticator PIN is needed.

## Credential state

Discoverable credential metadata and TPM-wrapped handles are stored in
`$XDG_DATA_HOME/tpm-fido/credentials.json` (normally
`~/.local/share/tpm-fido/credentials.json`). The directory is private (0700),
the file is 0600, writes are atomic and synced, and a process lock prevents two
instances sharing it. `--state-dir` overrides the directory. A persistent global
signature counter increases for each assertion, including across restarts and
clock changes; a failed save prevents signing.

Back up this directory to preserve discoverability and counters. Backups do not
make keys portable to another TPM. Clearing/changing the TPM owner hierarchy
makes old wrapped keys unusable; those credentials must be registered again.
Do not delete the state as a troubleshooting step. Corrupt state is reported,
not silently replaced.

`--backend memory` is only for development: its keys and state are ephemeral.

## Verification

```sh
go test -race ./...
go vet ./...
GOOS=linux GOARCH=386 go test ./...
GOOS=linux GOARCH=arm GOARM=5 go build ./...
```

Opt-in integration tests require `python-fido2`, access to `/dev/uhid`, and
permission to open the resulting `/dev/hidraw*` device:

```sh
TPM_FIDO_INTEGRATION=memory go test -v -run '^TestHIDIntegration$' .
TPM_FIDO_INTEGRATION=tpm go test -v -run '^TestHIDIntegration$' .
```

These create a transient test HID device and use an independent client to
verify registration, self-attestation, discoverable assertions, account
selection, counters, exclusion, cancellation, and U2F interoperability. The
TPM variant uses transient keys and never clears the TPM. Verification is
stubbed only inside the test binary and only for reserved test domains; these
tests do not validate desktop authentication or a live GitHub account flow.

For a live check, inspect `fido2-token -L` and `fido2-token -I /dev/hidrawN`.
The upgraded device should advertise `cbor`, `FIDO_2_0`, `rk`, and `uv`. Then
register a GitHub passkey, complete the Linux authentication prompt, and test
sign-in. Rebuilding alone does not replace an already running daemon.

Protocol references: [CTAP2.0](https://fidoalliance.org/specs/fido-v2.0-ps-20190130/fido-client-to-authenticator-protocol-v2.0-ps-20190130.html),
[GitHub passkeys](https://docs.github.com/en/authentication/authenticating-with-a-passkey/about-passkeys).
