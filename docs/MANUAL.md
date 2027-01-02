# The manual way: tpm2-tools and openssl

Everything `tpm2-verifier` does can be done by hand. This is also the reference for
what the tool reads.

## 1. Talk to the resource manager

```bash
export TPM2TOOLS_TCTI="device:/dev/tpmrm0"
```

The kernel resource manager avoids "out of memory" / busy errors when other
processes use the TPM. Reading NV usually requires root or membership in the
`tss` group.

## 2. Identify the vendor

```bash
tpm2_getcap properties-fixed | grep -A2 -E 'TPM2_PT_(MANUFACTURER|VENDOR_STRING|FIRMWARE_VERSION)'
```

`TPM2_PT_MANUFACTURER` is four ASCII characters, e.g. `INTC` (Intel PTT),
`IFX` (Infineon), `STM` (STMicroelectronics), `NTC` (Nuvoton), `AMD` (AMD fTPM),
`MSFT` (Microsoft/Hyper-V/Pluton), `GOOG` (Google), `IBM` (swtpm/IBM simulator).
`tpm2-verifier store list` shows which ones have a curated root.

## 3. List the NV indices

```bash
tpm2_getcap handles-nv-index   # which indices exist
tpm2_nvreadpublic              # with size and attributes
```

TCG EK Credential Profile indices:

| Index | Content |
|-------|---------|
| `0x01C00002` | RSA 2048 EK certificate (low range) |
| `0x01C00003` / `0x01C00004` | RSA 2048 EK nonce / template |
| `0x01C0000A` | ECC NIST P-256 EK certificate (low range) |
| `0x01C0000B` / `0x01C0000C` | ECC NIST P-256 EK nonce / template |
| `0x01C00012` | RSA 2048 EK certificate (H-1, high range) |
| `0x01C00014` | ECC NIST P-256 EK certificate (H-2) |
| `0x01C00016` / `0x01C00018` | ECC NIST P-384 / P-521 EK certificate (H-3 / H-4) |
| `0x01C0001A` | ECC SM2 P-256 EK certificate (H-5) |
| `0x01C0001C` / `0x01C0001E` | RSA 3072 / RSA 4096 EK certificate (H-6 / H-7) |
| `0x01C00100` - `0x01C001FF` | EK certificate chain: concatenated DER intermediates (Intel uses `0x01C00100`) |
| `0x01C08000` - `0x01C0FFFF` | Platform certificates |

## 4. Read the EK certificate(s)

```bash
tpm2_nvread -C o -o ek-rsa.der 0x01C00002
tpm2_nvread -C o -o ek-ecc.der 0x01C0000A
```

If owner read is not permitted, try index authorization: `tpm2_nvread -C 0x01C00002 ...`.
`tpm2_getekcertificate -o ek-rsa.der -o ek-ecc.der` reads the same indices. On
older Intel PTT the certificate is not in NV at all; `tpm2_getekcertificate`
can download it from Intel's online EK service instead (see its man page).

Some vendors pad the index; openssl reads only the first certificate and
ignores the rest, so this is harmless.

## 5. Read and split the per-device chain (Intel)

```bash
tpm2_nvread -C o -o chain.der 0x01C00100
```

The index holds concatenated DER certificates followed by padding. Each
certificate starts with `30 82 <2 byte length>`. Without any tool:

```bash
# list the top-level elements: offset, header length and content length
openssl asn1parse -inform der -in chain.der 2>/dev/null | grep 'd=0'
#     0:d=0  hl=4 l= 524 cons: SEQUENCE
#   528:d=0  hl=4 l= 612 cons: SEQUENCE
#  ...   (an error at the end is the padding)

# cut them out
n=3
openssl asn1parse -inform der -in chain.der 2>/dev/null | grep 'd=0' |
  sed -E 's/^ *([0-9]+):d=0 +hl= *([0-9]+) +l= *([0-9]+).*/\1 \2 \3/' |
  while read off hl len; do
    dd if=chain.der of=intel-int$n.der bs=1 skip=$off count=$((hl+len)) status=none
    n=$((n+1))
  done
```

## 6. Inspect and walk up via AIA

```bash
openssl x509 -inform der -in intel-int3.der -noout -subject -issuer -ext authorityInfoAccess,crlDistributionPoints
```

`CA Issuers - URI:` (AIA) points to the issuer certificate. Download it and
repeat until you reach a self-signed certificate (subject == issuer):

```bash
curl -sSO https://tsci.intel.com/content/OnDieCA/certs/MCC_00001881_OnDie_CA.cer
openssl x509 -inform der -in MCC_00001881_OnDie_CA.cer -noout -subject -issuer -ext authorityInfoAccess
```

**A root downloaded over AIA proves nothing on its own.** Compare its
fingerprint with the vendor store before trusting it:

```bash
openssl x509 -inform der -in OnDie_CA_RootCA_Certificate.cer -noout -fingerprint -sha256
grep -r sha256 ekroots/vendors/*/vendor.yaml
```

## 7. CRLs

`X509v3 CRL Distribution Points` names the CRL that lists the certificate.

```bash
curl -sSO https://tsci.intel.com/content/OnDieCA/crls/OnDie_CA_CSME_Indirect.crl
openssl crl -inform der -in OnDie_CA_CSME_Indirect.crl -noout -text
# check the CRL signature with its issuer
openssl crl -inform der -in OnDie_CA_CSME_Indirect.crl -CAfile ondie-ca-csme-intermediate.der -noout
```

If the distribution point has a `CRL Issuer`, the CRL is signed by that CA
rather than by the certificate's issuer: an *indirect CRL* (Intel's per-device
CAs use one). openssl needs `-extended_crl` for those.

## 8. Verify the chain

```bash
tpm2-verifier store export -o certs intel     # or use the files in ekroots/vendors/intel/
openssl verify -show_chain \
  -trusted certs/intel/roots/ondie-ca-root.der \
  -untrusted certs/intel/intermediates/ondie-ca-csme-intermediate.der \
  -untrusted certs/intel/intermediates/mcc-00001881-issuing-ca.der \
  -untrusted intel-int3.der -untrusted intel-int4.der -untrusted intel-int5.der \
  ek-rsa.der

# with revocation checks (all CRLs of the chain, indirect CRLs enabled)
openssl verify -show_chain -crl_check_all -extended_crl \
  -CRLfile OnDie_CA.crl -CRLfile OnDie_CA_CSME_Product.crl \
  -CRLfile MCC_00001881_OnDie_CA.crl -CRLfile OnDie_CA_CSME_Indirect.crl \
  -trusted ... -untrusted ... ek-rsa.der
```

## 9. Prove that the TPM holds the EK

```bash
# Create the EK from the default template; compare its key with the certificate's
tpm2_createek -c ek.ctx -G rsa -u ek.pub
tpm2_readpublic -c ek.ctx -f pem -o ek.pem
openssl x509 -in ek-rsa.der -inform DER -pubkey -noout > ekcert-key.pem
cmp ek.pem ekcert-key.pem && echo "EK matches the certificate"

# A key to bind the credential to (null hierarchy)
tpm2_createprimary -C n -G ecc -c obj.ctx
tpm2_readpublic -c obj.ctx -n obj.name

# Encrypt a random secret to the CERTIFICATE's key, in software
head -c 32 /dev/urandom > secret.bin
tpm2_makecredential -T none -u ekcert-key.pem -G rsa -s secret.bin \
  -n "$(xxd -p -c 256 obj.name)" -o cred.bin

# Let the TPM decrypt it with the EK (low range EKs need PolicySecret(endorsement))
tpm2_startauthsession --policy-session -S session.ctx
tpm2_policysecret -S session.ctx -c e
tpm2_activatecredential -c obj.ctx -C ek.ctx -i cred.bin -o actual.bin -P "session:session.ctx"
tpm2_flushcontext session.ctx
cmp secret.bin actual.bin && echo "PROVEN: this TPM holds the EK of the certificate"
```

Tested with tpm2-tools 5 against swtpm (without a resource manager, run
`tpm2_flushcontext -t` between the commands). For the ECC EK use `-G ecc`.
