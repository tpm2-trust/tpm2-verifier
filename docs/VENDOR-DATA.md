# Vendor data

The curated store of TPM vendor CAs: its layout, how it is found and checked, and how it is extended from submissions.

The vendor data lives in `ekroots/vendors/` (embedded by the `ekroots`
package; the packages install it as `/usr/share/tpm2-verifier/vendors`):

```
ekroots/vendors/
├── MANIFEST                        # SHA-256 of every file + version
├── MANIFEST.sig                    # ssh-keygen -Y sign signature of MANIFEST
└── intel/
    ├── vendor.yaml                 # metadata + certificate manifest
    ├── README.md                   # the vendor's PKI hierarchy and quirks
    ├── roots/ondie-ca-root.der
    └── intermediates/
        ├── ondie-ca-csme-intermediate.der
        └── mcc-00001881-issuing-ca.der
```

```yaml
id: intel
name: Intel Corporation
manufacturer_ids: [INTC]           # TPM2_PT_MANUFACTURER
chain_nv_indices: [0x01C00100]     # NV indices with per-device intermediates
accepted_critical_extensions: []   # vendor specific critical extensions to tolerate
certificates:
  - file: roots/ondie-ca-root.der
    role: root                     # root | intermediate
    source: https://tsci.intel.com/content/OnDieCA/certs/OnDie_CA_RootCA_Certificate.cer
    sha256: beb40bb7507b33967226aa80e084749fbb6593893c642e818d682e9a8d07fc24
    retrieved: 2026-10-10
```

Rules: every certificate file must be listed with its SHA-256 and source URL
(enforced by tests); roots must be self-signed CAs. Only roots are trust
anchors; intermediates only help to build chains.

## Where it is found, and how it is checked

Every command that needs the vendor data uses `./vendors`, or the directory
given with `-store`; nothing else is loaded. A missing directory is an error.

The vendor data holds the trust anchors, and it is a directory outside the
binary that someone else may have written (think of `sudo tpm2-verifier` in a
directory you do not own). So before it is used:

1. `MANIFEST` must list exactly the files present, with matching SHA-256.
   It has the `sha256sum` format: `cd vendors && sha256sum -c MANIFEST`.
2. `MANIFEST.sig` must be a valid SSH signature of `MANIFEST` (namespace
   `tpm2-verifier-vendors`) by an ed25519 key listed in
   [`manifest/allowed_signers`](../manifest/allowed_signers), which is compiled
   into the binary. The data is read once and used from memory, so files
   changed after the check are not used.

A mismatch or a broken signature is always an error. Data without a
signature by a trusted key (a working copy, a draft vendor directory,
your own CAs) is refused unless you pass `-allow-unsigned`; the hashes are
still checked if there is a `MANIFEST`, and a warning shows the data used.
Without signature the check only guards against accidents: anyone who can
write the directory can also rewrite the `MANIFEST`.

The version in `MANIFEST` is the date of the change (`2026.10.14`, then
`2026.10.14.2`, ...). `tpm2-verifier version` and `store verify` print it
together with the digest of the `MANIFEST` and the signer; debug bundles
record it in `analysis/vendor-data.txt`.

Maintainers, after changing `vendors/` by hand (`vendor import` does this
itself):

```bash
tpm2-verifier store manifest                    # new MANIFEST and version; removes the stale signature
ssh-keygen -Y sign -f ~/.ssh/<key> -n tpm2-verifier-vendors ekroots/vendors/MANIFEST   # writes MANIFEST.sig
tpm2-verifier store verify                      # OK only if signed by a key in manifest/allowed_signers
# independent of tpm2-verifier:
ssh-keygen -Y verify -f manifest/allowed_signers -I <principal> -n tpm2-verifier-vendors -s ekroots/vendors/MANIFEST.sig < ekroots/vendors/MANIFEST
```

The release workflow refuses to release vendor data that `store verify`
does not accept, and publishes it as `tpm2-verifier-vendors-<version>.tar.gz`
and in the packages. Signing happens on the maintainer's machine; the key is
not in CI.

Optional `domains: [tsci.intel.com]` lists the hosts the vendor publishes
certificates on; `vendor import` holds back certificates from other hosts.
`observations.yaml` (generated, not loaded by the store) records the TPMs
seen in submissions; the README of the vendor shows them between generated
markers.

## Extending the vendor data from submissions

Users send `tpm2-verifier debug-anon` output (or, privately, full `debug`
bundles), see [submissions/](../submissions/README.md). A pull request that adds a
file to `submissions/` gets an automatic `vendor review` in its CI job
summary; full bundles are refused there (`-anon-only`).

```bash
tpm2-verifier vendor review submissions/x.tar.gz        # read-only: plan and findings
tpm2-verifier vendor import submissions/x.tar.gz        # write vendors/<id>/
tpm2-verifier vendor import -accept <sha256> ...        # approve a root or flagged CA
tpm2-verifier vendor import -fixture testdata/bundles debug.tar.gz   # keep a full bundle as test fixture (with consent)
git diff vendors/
ssh-keygen -Y sign -f ~/.ssh/<key> -n tpm2-verifier-vendors ekroots/vendors/MANIFEST
```

The import changes `vendors/<id>/`: certificate files in `roots/` and
`intermediates/`; `vendor.yaml`, merged line by line so that comments and
layout stay (new vendors get a generated file with `description: TODO`);
`observations.yaml` (firmware, vendor string, NV layout, chain structure,
quirks; no device data; importing the same TPM twice adds nothing); and the
generated block of `README.md`. It also writes a new `MANIFEST` and removes
the old signature, so the result has to be signed again. If the result does
not load as a store, every change is undone.

Nothing in a submission is trusted:

- every certificate is **downloaded again** from its source URL; it is only
  taken if the vendor serves identical bytes, a different certificate is an
  error that blocks the import;
- **roots are never added automatically**: compare the SHA-256 with one the
  vendor publishes through another channel, then approve it with `-accept`;
- intermediates are added automatically only if they were downloaded again,
  come from one of the vendor's `domains` (new vendors: the domains are taken
  from the accepted certificates), and are signed by a root of the store or
  an approved one;
- certificates read from the TPM need approval even if published, as they
  are usually device specific; so do certificates without a URL;
- the public part of each chain must verify, and the EK's TCG manufacturer
  must match the TPM's (warning otherwise); incomplete chains and unhandled
  critical extensions are reported.
