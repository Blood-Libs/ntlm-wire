# `ntlm_wire` — Pure Blood Zero-Alloc MS-NLMP (NTLM v1/v2) Wire Codec & Crypto

<!-- blood-libs:header:start -->
<p align="left"><a href="https://github.com/Blood-Libs/ntlm-wire/actions/workflows/ci.yml"><img src="https://github.com/Blood-Libs/ntlm-wire/actions/workflows/ci.yml/badge.svg" alt="CI"></a> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/blood-v0026.svg" alt="Blood v0.0.26"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/caps-empty.svg" alt="caps: []"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/unsafe-zero.svg" alt="0 unsafe"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/wasm-freestanding.svg" alt="wasm32 0 imports"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/license-mit.svg" alt="MIT"> <a href="https://nerdofertas.com/"><img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/sponsor-nerd-ofertas.svg" alt="sponsor: Nerd Ofertas"></a></p>

> **Install (`Blood v0.0.26`):** `blood pkg add github:Blood-Libs/ntlm-wire@v0.1.0 --name ntlm_wire`
> **Docs & Benchmarks:** [blood-libs.github.io/ntlm-wire/](https://blood-libs.github.io/ntlm-wire/) · **Catalog:** [Blood-Libs Catalog](https://github.com/Blood-Libs/.github/blob/main/CATALOG.md) · **All 340 benchmarks:** [Blood-Libs/benchmarks](https://github.com/Blood-Libs/benchmarks) · **Category:** Security & Crypto

| Target | Blood `v0.0.26` | Rust `1.101` | Delta |
|---|---:|---:|---|
| Native x86_64 | 0.716 ms | 1.106 ms | **Blood 1.55× faster** |
| WASM32 `Oz` gz | 8.1 KiB | N/A (bindgen) | Blood only |
| Native ELF / RSS | 169.8 KiB / 1828 KiB | 339.3 KiB / 2116 KiB | -50% ELF |
| LLVM Tests | 24/24 passed (0.74s) | N/A | `0 failed` |
<!-- blood-libs:header:end -->

Clean-room, zero-allocation binary wire codec, stack-streaming cryptographic suite, deterministic
message builder, and constant-time verifier for **Microsoft `[MS-NLMP]` (NTLM v1/v2 Authentication
Protocol)** in pure **Blood `v0.0.26`**, inspired by `RavuAlHemio/ntlmclient` (`ntlmclient 0.2.0`).

Core capabilities:

- **Zero-Allocation MS-NLMP Cryptography (`crypto.blood`):**
  - Pure Blood unrolled stack-streaming **MD4** (RFC 1320), **MD5** (RFC 1321), and **HMAC-MD5**
    (RFC 2104 / RFC 2202) — zero heap allocations, zero external crypto libraries.
  - Zero-alloc UTF-8 <-> UTF-16LE transcoding (`utf16le_from_utf8_into`, `utf16le_upper_into`,
    `utf8_from_utf16le_into`) with surrogate-pair support and malformed-input rejection, plus direct
    streaming UTF-8/UTF-16LE hashing into `Md4` and `HmacMd5`.
  - Complete MS-NLMP §3.3.1–3.3.2 & §3.1.5.1.2 functions: `ntowfv1`, `ntowfv2`,
    `ntowfv2_from_nt_hash`, `ntlmv2_nt_proof_str`, `ntlmv2_nt_proof_str_parts`,
    `ntlmv2_lm_response`, `ntlmv2_session_base_key`, `compute_ntlmv2_secrets`, `compute_mic`,
    `verify_mic`, and constant-time `ct_eq_16` / `ct_eq`.
- **Zero-Allocation Wire Message Views (`message.blood`):**
  - `"NTLMSSP\0"` framing, `MessageType` (`1` Negotiate, `2` Challenge, `3` Authenticate), all 32
    MS-NLMP §2.2.2.5 `NegotiateFlags` bits, 8-byte `Version`, and anti-OOB/overflow `FieldRef`.
  - `NegotiateView` (Type 1, minimal 16B / 32B / 40B+ with OEM domain & workstation).
  - `ChallengeView` (Type 2, Unicode/OEM `target_name`, `server_challenge: [u8; 8]`, optional
    `Version`, and `@derive(Copy)` zero-alloc `TargetInfoIter` supporting all 11 `AV_PAIR` types
    `MsvAvEOL`..`MsvAvChannelBindings` including `SingleHostView` and Windows FILETIME timestamps).
  - `AuthenticateView` (Type 3, `NtlmV2ResponseView` parsing `NTProofStr`, `RespType`/`HiRespType`,
    FILETIME `timestamp`, `client_challenge`, embedded `TargetInfoIter`, plus automatic
    `MsvAvFlags`-driven 16-byte `MIC` extraction).
- **Deterministic Builders & Constant-Time Verifier (`writer.blood`):**
  - `AvPairWriter` and zero-alloc `SliceAvPairWriter` for all 11 `AV_PAIR` types.
  - Deterministic `build_negotiate[_into]`, `build_challenge[_into]`,
    `build_authenticate_ntlmv2[_into]`, and `build_authenticate_ntlmv2_with_mic[_into]` taking
    explicit caller `client_challenge: [u8; 8]` and `timestamp: u64` (`caps: []`, no ambient clock
    or OS RNG required).
  - Constant-time zero-alloc `verify_ntlmv2_authenticate`,
    `verify_ntlmv2_authenticate_with_nt_hash`, and `verify_ntlmv2_authenticate_with_mic`.

Design highlights:

- **Pure & freestanding:** `caps: []`, `0 unsafe`, `0 extern service`, zero external dependencies
  (`std` only), zero I/O — runs identically on native LLVM, BIR VM, and freestanding
  `wasm32-unknown-unknown` with **0 host imports** (unlike `ntlmclient 0.2.0`, which unconditionally
  pulls `rand 0.8` / `getrandom 0.2` and `chrono 0.4` clock features).
- **Proven zero-allocation hot paths:** Parsing Type 1/2/3, streaming `TargetInfoIter`, computing
  `NTOWFv1`/`NTOWFv2`/`NTProofStr`/`LMv2Response`/`SessionBaseKey`/`MIC`, building Type 1/2/3 into
  caller buffers, and verifying NTLMv2 + MIC execute with **0 heap allocations** — proven by
  `@budget(max_heap_allocs: 0)` unit tests and across the full 300-session benchmark fixture in the
  Blood BIR VM.
- **Spec-validated & fuzz-hardened:** Verified against all RFC 1320 (MD4), RFC 1321 (MD5),
  RFC 2202 (HMAC-MD5), and official Microsoft **MS-NLMP §4.2.4** NTLMv2 test vectors, plus
  `std.Tape` property round-trips and zero-trap fuzzing.

## Installation

Add `ntlm_wire` to your `package.blood`:

```blood
Package {
    name: "my_ntlm_service"
    src: "."
    deps: [
        Dep { name: "ntlm_wire", git: "https://github.com/Blood-Libs/ntlm-wire", tag: "v0.1.0", caps: [] }
    ]
    caps: []
}
```

## Quick Start

### Zero-Alloc Parsing & Constant-Time NTLMv2 Verification

```blood
let neg: ntlm_wire.NegotiateView = ntlm_wire.NegotiateView.parse(type1_bytes)?
let chal: ntlm_wire.ChallengeView = ntlm_wire.ChallengeView.parse(type2_bytes)?

let it: ntlm_wire.TargetInfoIter = chal.target_info_iter()
loop {
    let .Some(av) = it.next()? else { break }
    if av.id is .MsvAvTimestamp {
        let filetime: u64 = av.as_timestamp()?
        let _ = filetime
    }
}

// Constant-time NTProofStr + LMv2Response + MIC verification (0 heap allocs)
let verified: ntlm_wire.VerifiedNtlmV2 = ntlm_wire.verify_ntlmv2_authenticate_with_mic(
    type1_bytes,
    type2_bytes,
    type3_bytes,
    "Password",
)?
let _ = (neg.flags, verified.session_base_key, verified.timestamp)
```

### Deterministic Type 1 / Type 2 / Type 3 NTLMv2 Handshake Builder

```blood
let ver: ntlm_wire.Version = ntlm_wire.Version.default_v15()
let neg_wire: Vec<u8> = ntlm_wire.build_negotiate(
    ntlm_wire.NegotiateFlags.new(
        ntlm_wire.FLAG_NEGOTIATE_OEM
            | ntlm_wire.FLAG_REQUEST_TARGET
            | ntlm_wire.FLAG_NEGOTIATE_NTLM
            | ntlm_wire.FLAG_NEGOTIATE_VERSION,
    ),
    "CORP",
    "WKSTN-01",
    .Some(ver),
)?

let aw: ntlm_wire.AvPairWriter = ntlm_wire.AvPairWriter.new()
aw.add_nb_computer_name("DC01")?
aw.add_nb_domain_name("CORP")?
aw.add_flags(ntlm_wire.AV_FLAG_MIC_PRESENT)
aw.add_timestamp(134_116_000_000_000_000u64)
let target_info: Vec<u8> = aw.finish()

let auth_flags: ntlm_wire.NegotiateFlags = ntlm_wire.NegotiateFlags.new(
    ntlm_wire.FLAG_NEGOTIATE_UNICODE
        | ntlm_wire.FLAG_NEGOTIATE_NTLM
        | ntlm_wire.FLAG_NEGOTIATE_EXTENDED_SESSIONSECURITY
        | ntlm_wire.FLAG_NEGOTIATE_TARGET_INFO
        | ntlm_wire.FLAG_NEGOTIATE_VERSION,
)
let chal_wire: Vec<u8> = ntlm_wire.build_challenge(
    auth_flags,
    "CORP",
    server_challenge,
    [0u8; 8],
    target_info.view_of(),
    .Some(ver),
)?

let auth_wire: Vec<u8> = ntlm_wire.build_authenticate_ntlmv2_with_mic(
    neg_wire.view_of(),
    chal_wire.view_of(),
    server_challenge,
    target_info.view_of(),
    "alice",
    "CORP",
    "Password",
    "WKSTN-01",
    auth_flags,
    client_challenge,
    134_116_000_000_000_000u64,
    .Some(ver),
    true,
)?
```

## Module Overview

| File | Responsibility |
|---|---|
| `error.blood` | Zero-allocation `@derive(Copy, Eq, Show)` `NtlmError` taxonomy + checked math & slice helpers |
| `crypto.blood` | Unrolled stack-streaming MD4 (RFC 1320), MD5 (RFC 1321), HMAC-MD5 (RFC 2104), zero-alloc UTF-8 <-> UTF-16LE, `NTOWFv1`/`NTOWFv2`, `NTProofStr`, `LMv2Response`, `SessionBaseKey`, `MIC`, and `ct_eq_16` |
| `message.blood` | All 32 `NegotiateFlags`, `Version`, anti-OOB `FieldRef`, `AvId`/`AvPairView`/`SingleHostView`/`TargetInfoIter`, `NegotiateView`, `ChallengeView`, `NtlmV2ResponseView`, `AuthenticateView`, and `parse_message` |
| `writer.blood` | `AvPairWriter` & zero-alloc `SliceAvPairWriter`, deterministic `build_negotiate`/`build_challenge`/`build_authenticate_ntlmv2` (+ MIC), and constant-time `verify_ntlmv2_authenticate[_with_nt_hash|_with_mic]` |
| `crypto_vectors_tests.blood` | All 7 RFC 1320 MD4, 7 RFC 1321 MD5, 7 RFC 2202 HMAC-MD5, official MS-NLMP §4.2.4 NTLMv2 test vectors, UTF-16LE/UTF-8, and MIC tamper tests |
| `message_writer_tests.blood` | Type 1/2/3 round-trips, all 11 `AV_PAIR` types, full 3-message MIC handshakes, OEM/zero-LMv2 handling, and malformed/OOB rejection tests |
| `budget_property_tests.blood` | `@budget(max_heap_allocs: 0)` proofs across parse/crypto/build/verify, `std.Tape` property round-trips, and zero-trap wire fuzzing |

## Feature Parity vs Upstream (`RavuAlHemio/ntlmclient` `0.2.0`)

| Feature | Status | Notes |
|---|---|---|
| Type 1 / Type 2 / Type 3 Wire Parsing | Beyond upstream | Zero-alloc views; correctly decodes Type 1 OEM fields (fixes `ntlmclient 0.2.0` Unicode Type 1 bug fixed on trunk `1204e67`, and handles minimal 16B/32B Type 1 & 32B/48B Type 2) |
| `AV_PAIR` / `TargetInfo` (`0..=10` + `Unknown`) | Beyond upstream | `@derive(Copy)` zero-alloc `TargetInfoIter` + typed `MsvAvFlags`, `MsvAvTimestamp`, `MsvAvSingleHost`, `MsvAvChannelBindings` decoders |
| `NtlmV2ResponseView` (`NTLMv2_CLIENT_CHALLENGE`) | Beyond upstream | Structured parser for `NTProofStr`, `RespType`/`HiRespType`, FILETIME, client nonce, and embedded `AvPairs` |
| NTLMv2 Crypto (`MD4`, `MD5`, `HMAC-MD5`, `NTOWFv1/v2`) | Full | Pure Blood stack-streaming crypto with 0 external crates and 0 heap allocations |
| Deterministic `client_challenge` & `timestamp` | Beyond upstream | Caller-supplied nonce/FILETIME for `caps: []` determinism (upstream hardcodes `OsRng` and `Utc::now()`) |
| Message Integrity Code (`MIC`, MS-NLMP §3.1.5.1.2) | Beyond upstream | Full Type 3 MIC parsing (`MsvAvFlags & 0x02`), zero-copy streaming computation, building, and constant-time verification |
| Server-Side Constant-Time Verifier | Beyond upstream | Zero-alloc `verify_ntlmv2_authenticate[_with_nt_hash|_with_mic]` using `ct_eq_16` |
| Freestanding `wasm32-unknown-unknown` (`0` host imports) | Beyond upstream | Compiles cleanly with `0` host imports (`ntlmclient 0.2.0` pulls `rand 0.8` / `getrandom 0.2` and `chrono 0.4` clock features) |

<!-- blood-libs:benchmarks:start -->
## Benchmarks (Blood `v0.0.26` / pkg `v0.1.0` vs Rust `1.101`)

Measured on Linux x86_64 (AMD Ryzen 9 9950X3D, Ubuntu 24.04 Docker, Clang 18.1.3, LLD/`wasm-ld` 18.1.3, `rustc 1.101.0`, Node.js v22.24.0 V8, `wasm-opt` 108, `gzip -9 -n`) against `ntlmclient` 0.2.0 + `hmac` 0.12 + `md-5` 0.10 using identical fixtures, identical FNV-1a 64-bit output checksums (`3670963151724129890`), ABBA interleaving, and `5×` liveness gates. Full harness and all 172 libraries: [`Blood-Libs/benchmarks`](https://github.com/Blood-Libs/benchmarks).

**Workload:** 172-ntlm-wire Benchmark Workload (Microsoft MS-NLMP — NTLMv2 Wire Protocol + Crypto)

| Metric | Blood `v0.0.26` (`0 unsafe`) | Rust `1.101` (`lto=fat`) | Comparison |
|---|---:|---:|---|
| **Native x86_64 speed** (median, 15 ABBA) | 0.716 ms/call | 1.106 ms/call | **Blood 1.55× faster** |
| **Native Peak RSS** (`/usr/bin/time -v`) | 1828 KiB | 2116 KiB | -14% |
| **Native ELF binary** (stripped release) | 169.8 KiB | 339.3 KiB | -50% |
| **Release build time** (cold) | 1.7s | 7.0s | 4.1× faster Blood build |
| **WASM32 speed** (Node V8, 0 host imports) | 0.767 ms/call | N/A (not freestanding) | Only Blood runs freestanding |
| **WASM32 `speed` size** (raw / `gzip -9 -n`) | 30.8 KiB / **11.1 KiB** | N/A | Freestanding Blood only |
| **WASM32 `size + wasm-opt -Oz`** (raw / gz) | 17.2 KiB / **8.1 KiB** | N/A | Freestanding Blood only |
| **Native LLVM test suite** (`--engine native`) | `ok listed=0 picked=24 executed=24 passed=24 failed=0 skipped=0 refused=0` (0.74s) | — | 0 failed, 0 refused |

> **Honest note:** **Blood is 1.55× faster natively** (`0.716 ms` vs `1.106 ms`) and Blood runs **100% freestanding in WASM32** (`0.767 ms`, `8.1 KiB` `Oz` gz, `0` host imports), whereas `ntlmclient` 0.2.0 + `hmac` 0.12 + `md-5` 0.10 fails freestanding `wasm32-unknown-unknown`, with `0 unsafe`, `caps: []`, -50% native ELF, and -14% Peak RSS.
<!-- blood-libs:benchmarks:end -->

<!-- blood-libs:sponsor:start -->
## Sponsor

<p align="center">
  <a href="https://nerdofertas.com/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg">
      <img alt="Maintained and sponsored by Nerd Ofertas (nerdofertas.com)" src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg" width="100%">
    </picture>
  </a>
</p>

Maintained and sponsored by [Nerd Ofertas](https://nerdofertas.com/).
<!-- blood-libs:sponsor:end -->

## License

Licensed under the MIT License (`LICENSE`). See `NOTICE.md` for upstream attributions and
specification references.
