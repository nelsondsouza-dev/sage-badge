# Security policy

## Reporting vulnerabilities

Do not open public issues. Submit disclosures privately via GitHub Private Vulnerability Reporting by opening a draft advisory at `https://github.com/nelsondsouza-dev/sage-badge/security/advisories/new`.

Include reproduction steps, affected versions or commit SHAs, and security impact so we can respond within 72 hours. Only `main` and the latest tagged release receive security patches.

## Hardening boundaries

- Constant-time credential verification using `subtle` over SHA-256 secret digests, cryptographic owner passkey verification (`Ed25519` or `ECDSA_P256_SHA256_ASN1`) over single-use server-issued challenges, and single-client session binding with `binding_mismatch` audit records.
- Loopback and tailnet `Host` / `Origin` enforcement with strict security headers, plus `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used)]`.

Detailed threat analysis of authorization codes and sliding owner sessions lives in the [phone passkey threat model](docs/security/badge-phone-passkey-threat-model.md).
