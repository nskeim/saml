# CMVP / validated module references

## Module in use

| Component | Role |
| --- | --- |
| **AWS-LC** (FIPS build) | FIPS 140-3 validated cryptographic module |
| `aws-lc-fips-sys` | Rust sys crate that builds/links the FIPS module from source |
| `aws-lc-rs` (feature `fips`) | Safe Rust API used by this crate and by rustls's FIPS provider |

Pinned versions for a given checkout are recorded in `Cargo.lock` and copied
into evidence output by `./scripts/fips-evidence.sh` (`versions.txt`).

## How to verify validation status

1. Read the locked `aws-lc-fips-sys` / `aws-lc-rs` versions from evidence or:
   ```sh
   cargo tree -i aws-lc-fips-sys -p saml
   cargo tree -i aws-lc-rs -p saml
   ```
2. Consult the NIST CMVP validated-modules search for **AWS-LC** (active
   certificates):
   - <https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules/search>
3. Cross-check the module version / implementation guidance published by the
   AWS LibCrypto project for the FIPS build corresponding to that
   `aws-lc-fips-sys` release:
   - <https://github.com/aws/aws-lc>
   - <https://github.com/aws/aws-lc-rs>

Certificate numbers and module versions change over time as AWS-LC revalidates.
**Do not hard-code a stale certificate ID in compliance packages** — always
pair the lockfile versions from this repository revision with the live CMVP
listing.

## The pinned version, and what it costs

Checked on 2026-12-28: `aws-lc-rs` 1.17.1 with `aws-lc-fips-sys` 0.13.11 is
"AWS-LC FIPS 3.1.0", the version of certificate #5314. Later releases of
`aws-lc-rs` take a module that had no certificate on that day. So `Cargo.toml`
pins 1.17.1 exactly.

The version in a certificate does not get fixes. Known when it was pinned:

- `aws-lc-fips-sys` 0.13.11: RUSTSEC-2026-0042 (AWS-LC's own check of
  certificate revocation lists) and RUSTSEC-2026-0043 (AES-CCM). This crate uses
  neither.
- `rustls` from 0.23.44 on asks for `aws-lc-rs` 1.18, for ML-DSA signatures only.
  With this pin, Cargo selects 0.23.43 and `rustls-webpki` 0.103.13, which lack
  the fixes for RUSTSEC-2026-0285, -0346, -0348, -0349, and -0382. This concerns
  `ReqwestClient` and any other TLS of the application, not the SAML code. An
  application that uses TLS should add a patched `rustls` and `rustls-webpki`
  under `[patch.crates-io]`: the newest 0.23 and 0.103, with ML-DSA taken out and
  the requirement lowered to 1.17.

Whoever does not need a module with a certificate can raise the pin.

## What CMVP covers vs what this crate does

- CMVP validates the **cryptographic module** (AWS-LC), not the SAML protocol
  engine.
- This crate's evidence shows we **link and invoke** that module in FIPS mode
  for the operations in [CRYPTO_INVENTORY.md](CRYPTO_INVENTORY.md).
- A complete system authorization still needs platform, key management, and
  operational controls outside this repository.
