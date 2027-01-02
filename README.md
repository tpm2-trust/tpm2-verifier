# tpm2-verifier

Checks whether the TPM in your computer is a genuine chip from the vendor it
claims to be from. A TPM (Trusted Platform Module) is the security chip, or
firmware, that stores keys and measures the boot. Each TPM carries an
**endorsement key (EK)** and a certificate for it, issued by the vendor
through a chain of certificate authorities (CAs). tpm2-verifier reads that
certificate from the TPM, follows the chain up to the vendor's root CA,
checks every link for revocation, and can prove that the chip really holds
the certificate's private key.

It is for administrators and developers who want to know what TPM they are
dealing with, for maintainers adding TPM vendors, and for Go programs that
need to check an EK certificate. It is the Go successor of
[intel-ek-dechainer](https://github.com/tpm2-trust/ek-dechainer), for any
vendor. One command line tool (`tpm2-verifier`) and a Go library; pure Go,
no cgo, no openssl.

## How it fits

tpm2-verifier is one part of [tpm2-trust](https://github.com/tpm2-trust). Its
package `ekroots` is the curated store of TPM vendor root CAs that every
project there uses to judge a TPM: the shared core of
[kira](https://github.com/tpm2-trust/kira) embeds it, and through that core
the phone app [marify](https://github.com/tpm2-trust/marify) and the vault
[kira-vault](https://github.com/tpm2-trust/kira-vault). Vendors are added
here, never copied elsewhere.

## Status

- Working: reading the TPM (Linux `/dev/tpmrm0`, Windows TBS, swtpm),
  chain building with AIA download, CRL checks, proof of EK possession,
  debug bundles, the submission workflow
  ([roadmap](docs/ROADMAP.md)).
- Vendor store: **Intel only** so far; Infineon, STMicro, Nuvoton, AMD fTPM,
  Microsoft and Google are next. Other TPMs show as "vendor not known".
- Not yet released: no tagged release, no packages published, and the
  vendor data is not yet signed (`manifest/allowed_signers` names no key),
  so the command needs `-allow-unsigned` for now. The install commands
  below describe what a release ships.
- EK certificates not stored in the TPM (AMD fTPM, older Intel PTT) are
  not handled yet.

## Install

Every [release](https://github.com/tpm2-trust/tpm2-verifier/releases) has
static binaries (Linux amd64/arm64, Windows, macOS), an Arch Linux package and
a Debian 13 package; the Arch package is also in the AUR (`tpm2-verifier`).

```bash
sudo pacman -U tpm2-verifier-*.pkg.tar.zst      # Arch Linux (or: yay -S tpm2-verifier)
sudo apt install ./tpm2-verifier_*.deb          # Debian / Ubuntu
go install github.com/tpm2-trust/tpm2-verifier/cmd/tpm2-verifier@latest
```

The vendor data (`vendors/`) is not compiled in: tpm2-verifier uses
`./vendors` in the working directory, or the directory given with `-store`,
and stops with an error if there is none. The packages install it to
`/usr/share/tpm2-verifier/vendors`; with the binaries, download
`tpm2-verifier-vendors-<version>.tar.gz` from the release. Updated vendor data
can be dropped in without a new binary; see [Vendor data](docs/VENDOR-DATA.md) for
how it is checked.

```bash
tpm2-verifier version -store /usr/share/tpm2-verifier/vendors
# tpm2-verifier v0.1.0
# vendor data /usr/share/tpm2-verifier/vendors: version 2026.10.14, 5 files, manifest sha256 8a2e72bca53fca22, signed by ...
```

No cgo, no openssl needed. Linux first; it builds and runs on Windows too.
Packaging and the release workflow: [packaging/README.md](packaging/README.md).

## Quick start

Until the first release, build from a checkout (Go 1.24 or newer) and use
its vendor data:

```bash
git clone https://github.com/tpm2-trust/tpm2-verifier.git
cd tpm2-verifier
go build ./cmd/tpm2-verifier
sudo ./tpm2-verifier info -store ekroots/vendors -allow-unsigned          # vendor, NV, every EK verified
sudo ./tpm2-verifier info -prove -store ekroots/vendors -allow-unsigned   # also prove the TPM holds the EK
```

Reading the TPM needs access to `/dev/tpmrm0` (root or the `tss` group).
`verify` and `info` exit with 0 if trusted, 1 if not and 2 on errors. All
commands, the `-tpm` selector (swtpm, replayed bundles) and the output:
[docs/USAGE.md](docs/USAGE.md).

Your TPM's vendor is not in the store? Send the anonymized output of
`sudo tpm2-verifier debug-anon`; see [submissions/](submissions/README.md).

## Security and privacy

- **Vendor data is the trust anchor.** It is checked against its `MANIFEST`
  and an SSH signature by a key compiled into the binary; unsigned data is
  refused without `-allow-unsigned`, which only guards against accidents
  ([details](docs/VENDOR-DATA.md#where-it-is-found-and-how-it-is-checked)).
- **Read-only.** Only public data is read, no secrets are used, and the TPM
  is never pushed towards dictionary-attack lockout.
- **Downloads** (CRLs, issuer certificates) go to the public internet only;
  a root downloaded that way is never trusted unless it is in the store.
- **A trusted chain alone does not prove the chip**: a certificate can be
  copied into another TPM. Use `-prove` ([docs/PROVE.md](docs/PROVE.md)).
  Like any local check it trusts the machine it runs on.
- **`debug` bundles identify your machine** (they hold the EK certificate);
  `debug-anon` does not ([docs/DEBUG-BUNDLES.md](docs/DEBUG-BUNDLES.md)).

## Documentation

- [docs/USAGE.md](docs/USAGE.md): what the tool does, every command, `-tpm`, chain building, AIA, CRLs and their cache, network rules
- [docs/PROVE.md](docs/PROVE.md): proving the TPM holds the EK (`-prove`), results and EK templates
- [docs/DEBUG-BUNDLES.md](docs/DEBUG-BUNDLES.md): `debug` and `debug-anon`, what they contain and leave out
- [docs/VENDOR-DATA.md](docs/VENDOR-DATA.md): the vendor store's layout, its signed `MANIFEST`, extending it from submissions
- [docs/LIBRARY.md](docs/LIBRARY.md): the Go library: `ekroots`, `tpm`, `verify`, `possession` and the other packages
- [docs/MANUAL.md](docs/MANUAL.md): everything by hand with tpm2-tools and openssl
- [docs/ROADMAP.md](docs/ROADMAP.md): phases, done and open
- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md): tests and their fixtures
- [packaging/README.md](packaging/README.md): packages and the release workflow
- [submissions/README.md](submissions/README.md): sending data to add a vendor

## Contributing and testing

`go test ./...`, no hardware TPM needed; swtpm is used if installed
([docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)). New vendors come in through
[submissions](submissions/README.md).

## License

MIT, see [LICENSE](LICENSE).
