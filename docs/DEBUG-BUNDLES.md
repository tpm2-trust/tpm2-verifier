# Debug bundles for unknown vendors

Recording a TPM for analysis elsewhere (`debug`), and collecting what is needed to add its vendor without identifying it (`debug-anon`).

```bash
sudo tpm2-verifier debug                   # writes tpm2-verifier-debug-<manufacturer>-<time>.tar.gz
tpm2-verifier info -tpm bundle:tpm2-verifier-debug-IFX-20261011-120000.tar.gz   # anywhere, no TPM needed
```

A bundle records everything `tpm2-verifier` reads, so a TPM can be analyzed on
another machine exactly as if it were attached:

| File | Content |
|------|---------|
| `manifest.json` | tool version, OS, kernel, TPM sysfs attributes, DMI vendor/model/BIOS (no serial numbers or UUIDs; `-no-platform` omits all of it) |
| `tpm/properties.json`, `tpm/info.json` | all fixed TPM properties, raw and decoded |
| `tpm/nv.json`, `tpm/nv/*.bin` | every NV index: public area, read errors, content of the readable TCG indices |
| `analysis/summary.txt`, `analysis/report.json` | the `info -v` output and JSON report at creation time |
| `analysis/chains/<index>/<depth>-<source>.der` | every certificate of each EK chain, including those downloaded via AIA |

**Privacy:** the EK certificate uniquely identifies the TPM and thus the
machine. Share bundles only with people you trust with that, or use
`debug-anon`. No secrets, keys or measurements are included.

## Adding a vendor without revealing the TPM (`debug-anon`)

```bash
sudo tpm2-verifier debug-anon -o ifx            # directory; .tar.gz/.tgz writes an archive
tpm2-verifier info -allow-unsigned -store ifx/vendor   # try the draft vendor directory
tpm2-verifier debug-anon -tpm bundle:debug.tar.gz -o ifx.tar.gz   # from an existing bundle
```

`debug-anon` collects only what is needed to build the vendor directory. It
is not replayable, and nothing in it is unique to the TPM:

| File | Content |
|------|---------|
| `info.json` | TPM manufacturer, vendor string, firmware, spec; NV layout (index, attributes, size, readability, key type and CA flag of the certificates in it) without content; per EK the verification status, the chain structure and the chain |
| `certs/<sha256>.der` | the public CA certificates of the chains: from the vendor store or downloaded via AIA |
| `vendor/<id>/` | draft `vendor.yaml`, `README.md` (TPM, NV layout, hierarchy, quirks), `roots/`, `intermediates/` |

Certificates that are not public (the EK and per-device CAs) are only
described by their structure: key and signature algorithm, serial number
length, validity in days, CA flag, key usages, extensions (OID and critical
flag, no values), CRL/AIA/OCSP URLs, policies, TCG TPM attributes and quirks.
Their serial number, key, signature, key identifiers, fingerprint and dates
are not written. In their names, all values except C, O and TCG attributes
are replaced by `REDACTED` for the EK; for CAs only serialNumber, UID and
e-mail values and runs of 8+ hex digits (`-strict`: all values except C and O).
Each EK chain also gets a structure summary: the number of levels and the
type of every level, root first, e.g.
`root(ECDSA P-384) > vendor-ca(ECDSA P-384) x2 > device-ca(ECDSA P-256) x3 > ek(RSA 2048)`
(`vendor-ca`: published, `device-ca`: not published, usually per device).
The issuer name of the last device specific CA is kept, as it names the
vendor CA to look for. The NV content (EK, chain, nonce, templates, platform
certificates) is not included.

A certificate counts as public if it is in the vendor store or published at
the AIA URL of a certificate in the chain. A vendor CA stored in NV and
published nowhere looks device specific; if you know it is shared by all
devices, include it with `-include <sha256>` (the fingerprints are printed,
not written). `-platform` adds the DMI vendor/model strings (no BIOS, no
serials).

Bundles are also test fixtures: every bundle in `testdata/bundles/` is
replayed by the tests and must still produce the status recorded in it.
`testdata/bundles/swtpm-localca.tar.gz` is a swtpm provisioned by
`swtpm_setup`, an example of a vendor that is not in the store.
