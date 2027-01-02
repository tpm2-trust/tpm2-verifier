# Roadmap

| Phase | Content | State |
|-------|---------|-------|
| 0 | Repository, vendor store format, Intel migrated | done |
| 1 | `certparse` + `verify`, offline verification of files, CLI `inspect`/`split`/`verify`/`store` | done |
| 1b | CRLs fetched from the distribution points, signature checked, cached locally | done |
| 2 | Read the TPM directly (pure Go, `/dev/tpmrm0`, Windows TBS, swtpm): `tpm2-verifier info` / `verify` / `export` | done |
| 3 | Debug bundle for unknown vendors (`tpm2-verifier debug`), replayable with `-tpm bundle:` and as test fixture; `debug-anon` with a draft vendor directory | done |
| 4 | Walk AIA up to the root for vendors without a stored chain | done |
| 4b | Submissions: `vendor review`/`import`, observations, CI review of `submissions/` | done |
| 4c | Vendor data as a directory next to the binary, with a versioned, SSH-signed `MANIFEST` | done |
| 5 | More vendors: Infineon, STMicro, Nuvoton, AMD fTPM, Microsoft, Google | next |
| 6 | Proof of EK possession (`-prove`): recreate the EK from its template, MakeCredential/ActivateCredential | done |
| 7 | EK certificates not stored in NV (AMD fTPM, older Intel PTT: download from the vendor's EK service by EK public key) | open |
