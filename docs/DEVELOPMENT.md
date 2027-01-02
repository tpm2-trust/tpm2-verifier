# Development

```bash
go test ./...
```

Tests need no hardware TPM:

- the Intel root and static intermediates and Intel's published CRLs
  (`testdata/intel/crls`) are real-world fixtures,
- `internal/testpki` generates a synthetic hierarchy with the same shape as
  Intel's (seven levels, empty EK subject, critical TCG subjectAltName,
  indirect CRL),
- if [swtpm](https://github.com/stefanberger/swtpm) is installed, the TPM
  code is tested against it end to end (provisioned NV indices, chunked
  reads, authorization rules, `info`/`verify`/`export`/`debug`); otherwise
  those tests are skipped,
- debug bundles in `testdata/bundles/` are replayed as regression fixtures.

Real EK certificates identify a device, so they are not committed.
