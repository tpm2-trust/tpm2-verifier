# The Go library

Using tpm2-verifier from Go: the embedded EK root store `ekroots`, and the packages behind the command.

## The EK roots, embedded: `ekroots`

The curated vendor store, for every program that checks a TPM's EK
certificate (kira's core, and through it the Marify app, kira and
its vault): the vendor data of `ekroots/vendors/`, embedded at build time and
checked at load against its `MANIFEST` and - once `manifest/allowed_signers`
names a key - its signature `MANIFEST.sig`. Nothing is added at runtime.

```go
import "github.com/tpm2-trust/tpm2-verifier/ekroots"

r := ekroots.Check(ekCertDER, intermediatesDER, time.Now()) // offline: no download, no CRL
switch r.Status {
case ekroots.Verified:      // the chain ends at a root of the TPM's vendor (r.Vendor)
case ekroots.VendorUnknown: // the vendor is not in the store yet: not untrusted,
                            // a risk to weigh (r.Detail says so)
case ekroots.Failed:        // a known vendor's TPM whose chain does not verify
}
d, _ := ekroots.Data()      // version, files, signed by whom
```

## The rest

```go
import (
	"github.com/tpm2-trust/tpm2-verifier/fetch"
	"github.com/tpm2-trust/tpm2-verifier/possession"
	"github.com/tpm2-trust/tpm2-verifier/store"
	"github.com/tpm2-trust/tpm2-verifier/tpm"
	"github.com/tpm2-trust/tpm2-verifier/verify"
)

t, _ := tpm.Open("")                      // /dev/tpmrm0, TBS, or a TCTI spec
defer t.Close()
scan, _ := t.Scan(ctx)                    // identity + all TCG NV indices, parsed
fmt.Println(scan.Info.Manufacturer)       // "INTC"

// vendors/, checked against its MANIFEST, signed by a built-in key
st, _, _ := store.Open("vendors", store.OpenOptions{})
cacheDir, _ := fetch.DefaultCacheDir()
v := verify.New(st, verify.WithCRLFetcher(fetch.New(fetch.WithCacheDir(cacheDir))))

for _, ek := range scan.EKCertificates() {
	rep, _ := v.Verify(ctx, ek.Certificates[0], scan.ChainCertificates())
	fmt.Println(tpm.HexIndex(ek.Index), rep.Status, rep.Vendor) // 0x01C00002 trusted intel
	for _, l := range rep.Chain {
		fmt.Println(l.Subject, l.Source, l.Revocation.Status, l.Revocation.Source)
	}
	// Prove that this TPM holds the EK (pass the EK template and nonce
	// index contents for the low range if the TPM has them).
	if d, ok := t.Backend().(*tpm.Device); ok {
		res := possession.Prove(d.Transport(), ek.Index, ek.Certificates[0].PublicKey, nil, nil, possession.Options{})
		fmt.Println(res.Status) // proven
	}
}
```

Files instead of a TPM: `certparse.Parse(ekDER)`, `certparse.ParseAll(chainBlob)`
(concatenated DER, padding ignored), `certparse.ParseCRL(crlDER)` and
`verify.WithCRLs(...)`. `tpm.Fake` is an in-memory TPM for tests.

| Package     | Purpose |
|-------------|---------|
| `bundle`    | Records a TPM into a debug bundle and replays it as a `tpm.Fake` |
| `vendorinfo` | Collects the non-identifying information to add a vendor (`debug-anon`), with a draft vendor directory |
| `vendorimport` | Reviews submissions (bundles, debug-anon output) and merges them into a vendor directory tree |
| `tpm`       | Reads TPM properties and NV indices (go-tpm, pure Go): Linux device, Windows TBS, swtpm; NV index labels; `Fake` backend |
| `fetch`     | Downloads CRLs (CDP) and issuer certificates (AIA) into the local cache |
| `certparse` | DER chain splitting, certificate parsing with TCG extensions (critical subjectAltName with TPM identity, EK EKU), CRL distribution points with `cRLIssuer`, indirect CRLs, SHA-1 signatures of legacy vendor PKIs |
| `store`     | Loads and validates the vendor trust store (fingerprints, root self-signature, CA flag) |
| `verify`    | Chain building and validation with a per-link report: signature, validity, path length, critical extensions, revocation |
| `possession` | Proof that the TPM holds the EK certificate's private key: EK templates (TCG L-1/L-2, H-1..H-7, NV template and nonce), key comparison, MakeCredential/ActivateCredential |
| `manifest`  | The vendor data MANIFEST (SHA-256 of every file, version) and its SSH signature |

Why not `x509.Certificate.Verify`? EK certificates have an empty subject with a
*critical* subjectAltName that only holds a TCG `directoryName`. The standard
library rejects that as an unhandled critical extension, does not check CRLs,
and returns one error instead of a report per link.

If a vendor uses negative serial numbers, programs using the library need
`//go:debug x509negativeserial=1` in their main package (`tpm2-verifier` has it).
