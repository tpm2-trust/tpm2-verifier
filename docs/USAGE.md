# Using the tpm2-verifier command

What the tool does, its commands, how it builds chains and checks revocation. Install: [README](../README.md#install).

## What it does

A pure Go library and CLI (`tpm2-verifier`) to inspect and verify TPM 2.0
endorsement key (EK) certificates and their vendor certificate chains, with a
curated, fingerprint-pinned store of TPM vendor root CAs, shipped as a signed
data directory next to the binary.

It is the Go successor of [intel-ek-dechainer](https://github.com/tpm2-trust/ek-dechainer)
and does everything it did (split the per-device chain from NV, verify against
the Intel OnDie CA) for any vendor. It also reads the TPM directly, completes
chains via AIA, and checks every certificate of the chain against the CRLs
named in its distribution points, including indirect CRLs. CRLs are cached
locally, and their signatures are verified. For TPMs of unknown vendors it
writes a debug bundle that can be replayed and analyzed anywhere.

## CLI

```bash
# Everything in one go: vendor, firmware, all NV indices, every EK certificate
# verified up to the vendor root, every CA checked against its CRL
tpm2-verifier info            # -v for attributes, fingerprints, CRL details; -json

tpm2-verifier info -prove     # also prove that this TPM holds the EK's private key (PROVE.md)
tpm2-verifier verify          # only the verification of the EK certificates in the TPM
tpm2-verifier export -o out   # EK certs, chain, raw NV, vendor CAs + matching openssl command
tpm2-verifier debug           # debug bundle for unknown vendors / bug reports (DEBUG-BUNDLES.md)
tpm2-verifier debug-anon      # what is needed to add the vendor, without identifying data

# The same for files, e.g. read with tpm2-tools (see MANUAL.md)
tpm2-verifier verify ek.der chain.der
tpm2-verifier inspect ek.der chain.der some.crl   # details, AIA/CDP URLs, TCG quirks, store matches
tpm2-verifier split -o out chain.der              # one file per certificate
tpm2-verifier split -p intel-int -s 3 chain.der   # intel-ek-dechainer naming: intel-int3..5.der

tpm2-verifier store list | show intel | export -o certs
tpm2-verifier store verify                        # check vendors/ against its signed MANIFEST
tpm2-verifier version                             # program and vendor data version
tpm2-verifier cache list | clear | path

# Maintainers: turn submissions into vendor store changes (VENDOR-DATA.md)
tpm2-verifier vendor review submissions/x.tar.gz
tpm2-verifier vendor import -accept <sha256> submissions/x.tar.gz
```

Reading the TPM needs access to `/dev/tpmrm0` (root or the `tss` group).
`-tpm` selects another TPM, using the TCTI syntax of tpm2-tools
(`TPM2TOOLS_TCTI` is honored too):

| `-tpm` | TPM |
|--------|-----|
| (empty) | `/dev/tpmrm0`, falling back to `/dev/tpm0`; TBS on Windows |
| `device:/dev/tpm0` | a TPM character device |
| `swtpm:host=localhost,port=2321` | [swtpm](https://github.com/stefanberger/swtpm) with `--server type=tcp` |
| `swtpm:path=/run/swtpm.sock` | swtpm with `--server type=unixio` |
| `bundle:file.tar.gz` | replay a [debug bundle](DEBUG-BUNDLES.md) |

Only public data is read and no secrets are used: indices are read with
owner authorization and an empty password (if `ownerread` is set), or with
index authorization only if `no_da` is set, so a TPM can never be pushed
towards dictionary attack lockout. Only the TCG range `0x01C00000-0x01C0FFFF`
is read; other indices are only listed.

Expected output of `tpm2-verifier verify` on an Intel PTT machine (format illustration):

```
TPM 0x01C00002 (ek-certificate RSA 2048 (low)): TRUSTED (vendor intel)
TPM: manufacturer INTC, model "...", version ...
Chain:
  depth=0: <empty> [leaf] revocation=good
  depth=1: CN=CSME MCC PTT  01SVN [provided] revocation=good
  depth=2: CN=CSME MCC SVN01 Kernel CA [provided] revocation=good
  depth=3: CN=CSME MCC ROM CA [provided] revocation=good
  depth=4: CN=www.intel.com,OU=On Die CSME P_MCC 00001881 Issuing CA [store:intel/intermediates/mcc-00001881-issuing-ca.der] revocation=good
  depth=5: CN=www.intel.com,OU=OnDie CA CSME Intermediate CA [store:intel/intermediates/ondie-ca-csme-intermediate.der] revocation=good
  depth=6: CN=www.intel.com,OU=OnDie CA Root Cert Signing,... [store:intel/roots/ondie-ca-root.der, trust anchor]
```

`verify` and `info` exit with 0 if trusted, 1 if not (`untrusted-root`,
`incomplete`, `revoked`, `invalid`, or no EK certificate) and 2 on errors.

### Chain building and AIA

The chain is built from the EK certificate upwards using, in this order of
preference, the store's trust anchors, the certificates read from the TPM's
chain NV indices and the store's intermediates. If no issuer is known, the
issuer certificate is downloaded from the certificate's AIA "CA Issuers" URL
(DER, PEM or PKCS#7 `.p7c`) and cached in `~/.cache/tpm2-verifier/certs/`.
Downloaded certificates are only used as intermediates: a root obtained via
AIA is reported (`untrusted-root`, with its SHA-256) but never trusted unless
the identical certificate is in the vendor store.

### Revocation and the CRL cache

Each certificate of the chain (except the trust anchor) is checked against the
CRL named in its CRL distribution point. The CRL's signature is verified with
the CA that issued it, which must be in the verified chain or in the vendor
store. For an indirect CRL, that CA is the one named as `cRLIssuer`. A CRL that
cannot be verified is not used, and a CRL past its `nextUpdate` counts as stale.

| `-revocation` | Effect |
|---------------|--------|
| `best-effort` (default) | revoked certificates fail; unknown status is reported only |
| `require` | unknown status (no CRL, stale, bad signature) also fails |
| `off` | no checks |

Downloaded CRLs are cached in `~/.cache/tpm2-verifier/crls/` (Windows:
`%LocalAppData%\tpm2-verifier\crls`). The folder layout mirrors the URL, and a
`.json` file next to each CRL records the URL, fetch time and SHA-256:

```
~/.cache/tpm2-verifier/crls/tsci.intel.com/content/OnDieCA/crls/OnDie_CA_CSME_Indirect.crl
~/.cache/tpm2-verifier/crls/tsci.intel.com/content/OnDieCA/crls/OnDie_CA_CSME_Indirect.crl.json
```

A cached CRL is reused for 24 hours and refetched sooner if its `nextUpdate` has passed (with
`If-None-Match`/`If-Modified-Since`). If the download fails, the cached copy
is used with a warning. A CRL with a lower CRL number never replaces a newer
cached one. `-offline` uses the cache only, `-no-fetch` disables all
downloads (CRLs and AIA), `-crl file` adds local CRLs.

URLs come from certificates and vendor submissions, which anyone can make, so
downloads reach the public internet only: an address that is loopback,
private (RFC 1918, ULA), link-local (cloud metadata), CGNAT, multicast or
reserved is refused where it is dialed - after DNS and on every redirect (at
most 5, http(s) only). A proxy from `HTTPS_PROXY`/`HTTP_PROXY` is used as
such. In Go, `fetch.WithPrivateNetworks(true)` lifts the check (a mirror on a
private network); a client given with `fetch.WithClient` is the caller's.

