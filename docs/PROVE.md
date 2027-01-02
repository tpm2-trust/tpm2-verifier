# Proving the TPM is genuine (`-prove`)

Why a trusted certificate chain is not enough, and how `-prove` closes the gap.

A trusted chain shows that the EK certificate stored in the TPM was issued
by the vendor. It does not show that the TPM you are talking to is the one
it was issued for: a certificate can be copied into the NV of another TPM,
or of a software TPM. `-prove` (for `info`, `verify`, `debug` and
`debug-anon`) closes that gap for every EK certificate:

1. The EK is created again from its TCG template (`TPM2_CreatePrimary` in the
   endorsement hierarchy; the TPM always derives the same key from its
   endorsement seed) and compared with the public key in the certificate.
   A vendor template in the EK template index and a nonce in the EK nonce
   index (low range) are used as the TCG EK Credential Profile specifies.
2. A random secret is encrypted to the **certificate's** public key
   (MakeCredential, in software) and the TPM is asked to decrypt it with
   `TPM2_ActivateCredential` using the EK. Only a TPM holding the private
   key returns the secret.

```
Possession: PROVEN (TCG template L-1 (RSA 2048), 1.4s)
  the TPM decrypted a credential encrypted to the certificate's public key (TPM2_ActivateCredential)
Verdict: GENUINE: the certificate chains to vendor intel and this TPM holds its private key
```

| Possession | Meaning |
|------------|---------|
| `proven` | the TPM holds the certificate's private key |
| `key-mismatch` | the EK created from the template is another key: the certificate belongs to another TPM, or the vendor uses a non-default EK template |
| `failed` | the TPM reports the certificate's key but cannot use it: an impostor |
| `unsupported` | no proof possible: replayed bundle, SM2 (H-5), unknown index |
| `error` | a TPM command failed, e.g. the endorsement hierarchy has a password (`-endorsement-auth`) |

With `-prove`, the exit status is 0 only if every EK certificate is trusted
**and** proven. Step 1 alone proves nothing (a fake TPM can return any public
key); it tells a wrong template apart from a wrong TPM. The proof needs the
live TPM: replaying a bundle reports `unsupported`, `debug` records the
result in `analysis/possession.json`, `debug-anon` records status and
template, and `vendor import` shows them per observation.

Templates: L-1/L-2 (low range) are the go-tpm reference templates. H-1 to
H-7 (high range) use the PolicyB digests of the TCG EK Credential Profile
2.5; all are tested with swtpm, and L-1, L-2 and H-3 are confirmed on Intel
PTT (firmware 600.15). A wrong template can only cause `key-mismatch`, never
a false `proven`.

Like any local check, this trusts the software on the machine it runs on. To
attest a remote machine, the verifier must run elsewhere and send the
credential to it (remote attestation), which is outside the scope of this
tool.
