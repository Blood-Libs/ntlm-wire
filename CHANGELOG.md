# Changelog

All notable changes to `ntlm_wire` (`Blood-Libs/ntlm-wire`) will be documented in this file.

## [0.1.0] - 2026-12-31

### Added
- **Error Taxonomy & Checked Binary Utilities (`error.blood`):**
  - Zero-allocation `@derive(Copy, Eq, Show)` `NtlmError` covering signature/type validation,
    anti-OOB/overflow `FieldRef` bounds, `AV_PAIR` structure and typed lengths, UTF-8/UTF-16LE
    encoding errors, NTLMv2 response format, MIC placement, and constant-time auth failure.
  - Checked `u64` addition, `u16` length guard, zero-alloc `slice_eq`, and fixed-array loaders.
- **Zero-Allocation MS-NLMP Cryptography & UTF-16LE (`crypto.blood`):**
  - Unrolled stack-streaming **MD4** (RFC 1320), **MD5** (RFC 1321), and **HMAC-MD5** (RFC 2104 /
    RFC 2202) with fast 16-byte key initializer (`HmacMd5.new_key16`).
  - Zero-alloc UTF-8 <-> UTF-16LE transcoders (`utf16le_from_utf8_into`, `utf16le_upper_into`,
    `utf8_from_utf16le_into`, `utf16le_byte_len`, `utf8_byte_len_from_utf16le`) with surrogate-pair
    and malformed-sequence validation, plus direct streaming UTF-8/UTF-16LE hashing into MD4/HMAC-MD5.
  - MS-NLMP §3.3.1–3.3.2 & §3.1.5.1.2 functions: `ntowfv1`, `ntowfv2`, `ntowfv2_from_nt_hash`,
    `ntowfv2_from_wire`, `ntlmv2_nt_proof_str`, `ntlmv2_nt_proof_str_parts`, `ntlmv2_lm_response`,
    `ntlmv2_session_base_key`, `compute_ntlmv2_secrets`, `compute_mic`, `verify_mic`, and
    constant-time `ct_eq_16` / `ct_eq`.
- **Zero-Allocation Wire Parsers & Views (`message.blood`):**
  - All 32 MS-NLMP §2.2.2.5 `NegotiateFlags` constants & helpers, 8-byte `Version`, overflow-safe
    `FieldRef`, `AvId` (`0..=10` + `Unknown`), `SingleHostView`, `AvPairView`, and `@derive(Copy)`
    streaming `TargetInfoIter`.
  - Zero-copy `NegotiateView` (Type 1), `ChallengeView` (Type 2), `NtlmV2ResponseView`,
    `AuthenticateView` (Type 3 with `MsvAvFlags`-driven `MIC` extraction), and `parse_message`.
- **Deterministic Builders, `AvPairWriter` & Verifier (`writer.blood`):**
  - Zero-alloc `SliceAvPairWriter` and owned `AvPairWriter` covering all 11 `AV_PAIR` types.
  - Deterministic `build_negotiate[_into]`, `build_challenge[_into]`,
    `build_authenticate_ntlmv2[_into]`, and `build_authenticate_ntlmv2_with_mic[_into]` accepting
    explicit caller `client_challenge: [u8; 8]` and `timestamp: u64` for pure `caps: []` operation.
  - Constant-time zero-alloc `verify_ntlmv2_authenticate`, `verify_ntlmv2_authenticate_with_nt_hash`,
    and `verify_ntlmv2_authenticate_with_mic`.
- **Verification Suite (`crypto_vectors_tests.blood`, `message_writer_tests.blood`, `budget_property_tests.blood`):**
  - 24 tests covering all 7 RFC 1320 (MD4), 7 RFC 1321 (MD5), and 7 RFC 2202 (HMAC-MD5) vectors,
    official Microsoft MS-NLMP §4.2.4 NTLMv2 test vectors, full 3-message MIC handshakes and tamper
    rejection, `@budget(max_heap_allocs: 0)` proofs, `std.Tape` property round-trips, and zero-trap
    wire fuzzing.
