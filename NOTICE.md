# NOTICE

`ntlm_wire` (`Blood-Libs/ntlm-wire`) is an independent, clean-room pure Blood implementation of
the Microsoft MS-NLMP (NTLM v1/v2 Authentication Wire Protocol) binary codec, stack-streaming
MD4/MD5/HMAC-MD5 cryptography, UTF-16LE/UTF-8 transcoding, deterministic builders, and
constant-time verifier.

## Upstream Reference Studied

- **Project:** `RavuAlHemio/ntlmclient` (crate `ntlmclient` `0.2.0`)
  - **Repository:** <https://github.com/RavuAlHemio/ntlmclient>
  - **Commit SHA studied (trunk HEAD):** `1204e67e39bc8842863e866e28128e0c04ad8c30` (`negotiate: domain and workstation are always OEM-encoded`)
  - **Crates.io `ntlmclient 0.2.0` VCS SHA (`.cargo_vcs_info.json`):** `2d01f7ccea37a5e7f2adf6f807dbcb7ddc7473d8`
  - **Original Author:** Ondřej Hošek (a.k.a. RavuAlHemio)
  - **Original License:** `CC0-1.0`

## Specifications Implemented

- **Microsoft `[MS-NLMP]` — NT LAN Manager (NTLM) Authentication Protocol:**
  - Wire framing (`"NTLMSSP\0"` signature, `MessageType` 1/2/3, 32-bit `NegotiateFlags` §2.2.2.5,
    8-byte `VERSION` §2.2.2.10, 8-byte `FieldRef` security buffers with overflow/OOB guards).
  - Type 1 `NEGOTIATE_MESSAGE` (§2.2.1.1), Type 2 `CHALLENGE_MESSAGE` (§2.2.1.2), and Type 3
    `AUTHENTICATE_MESSAGE` (§2.2.1.3) including 16-byte `MIC` (§3.1.5.1.2).
  - `AV_PAIR` target information structures (§2.2.2.1): `MsvAvEOL` (0) through
    `MsvAvChannelBindings` (10), including 48-byte `Single_Host_Data` (§2.2.2.2) and Windows
    FILETIME `MsvAvTimestamp`.
  - `NTLMv2_CLIENT_CHALLENGE` (§2.2.2.7), `NTOWFv1` (§3.3.1), `NTOWFv2` / `NTProofStr` /
    `LMv2Response` / `SessionBaseKey` (§3.3.2), and official §4.2.4 NTLMv2 test vectors.
- **RFC 1320** — The MD4 Message-Digest Algorithm
- **RFC 1321** — The MD5 Message-Digest Algorithm
- **RFC 2104 / RFC 2202** — HMAC: Keyed-Hashing for Message Authentication (HMAC-MD5)

This repository contains no code copied verbatim from any upstream Rust crate; all Blood source
files are original implementations written in Blood `v0.0.26` and licensed under the MIT License
(see `LICENSE`).
