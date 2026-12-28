# `rattle_tls_aes`

Pure-Rattle, branchless, constant-time FIPS 197 AES-128 & AES-256 block ciphers and NIST SP 800-38D AES-128-GCM (`0x1301`) / AES-256-GCM (`0x1302`) AEAD with zero S-box lookup tables, zero C, and zero `unsafe`.

## Verified Specification

All 12 public functions carry machine-checked, value-level AnTT proofs (`full_spec`, 0 axioms, 0 proof holes) against the algebraic FIPS 197 & SP 800-38D specification in `specs/Lib.antt`:

- GF(2⁸) arithmetic & algebraic S-box: `xtime`, `gf256_mul`, `aes_sbox`
- FIPS 197 key schedules & block ciphers: `aes128_expand_key`, `aes256_expand_key`, `aes128_encrypt_block`, `aes256_encrypt_block`
- NIST SP 800-38D GHASH & AEAD: `gf128_mul`, `aes128_gcm_seal`, `aes128_gcm_open`, `aes256_gcm_seal`, `aes256_gcm_open`
