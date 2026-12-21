//! Boundary and error-path tests of the fork, beyond the KAT vectors.

use hacspec_lib::*;
use hpke::*;
use hpke_aead::*;
use hpke_errors::*;
use hpke_kdf::KDF;
use hpke_kem::*;

const SEQ_MAX: u64 = 0xFFFF_FFFF_FFFF_FFFFu64;

fn suite(mode: Mode, aead: AEAD) -> HPKEConfig {
    HPKEConfig(mode, KEM::DHKEM_X25519_HKDF_SHA256, KDF::HKDF_SHA256, aead)
}

fn keys() -> (ByteSeq, ByteSeq) {
    DeriveKeyPair(
        KEM::DHKEM_X25519_HKDF_SHA256,
        &ByteSeq::from_hex("93c7c22beb0f44ae5582c9197f4d7ec393c7c22beb0f44ae5582c9197f4d7ec3"),
    )
    .expect("key pair")
}

fn ikm_e() -> ByteSeq {
    ByteSeq::from_hex("53dd33701a0486b1a3630e82b20eabf953dd33701a0486b1a3630e82b20eabf9")
}

/// A sender and a receiver context with the same keys, both at `seq`.
fn contexts(aead: AEAD, seq: u64) -> ((ByteSeq, ByteSeq, u64, ByteSeq), (ByteSeq, ByteSeq, u64, ByteSeq)) {
    let config = suite(Mode::mode_base, aead);
    let (sk_r, pk_r) = keys();
    let info = ByteSeq::new(0);
    let (enc, (k, n, _, e)) = SetupBaseS(config, &pk_r, &info, ikm_e()).expect("setup S");
    let (k2, n2, _, e2) = SetupBaseR(config, &enc, &sk_r, &info).expect("setup R");
    ((k, n, seq, e), (k2, n2, seq, e2))
}

/// Seal and open round trip at counter values around the old u32 limit.
#[test]
fn context_round_trip_across_u32_limit() {
    let aead = AEAD::ChaCha20Poly1305;
    let aad = ByteSeq::from_hex("0102");
    let pt = ByteSeq::from_hex("48656c6c6f");
    let mut previous = ByteSeq::new(0);
    for seq in [0xFFFF_FFFEu64, 0xFFFF_FFFFu64, 0x1_0000_0000u64, 0x1_0000_0001u64] {
        let (s, r) = contexts(aead, seq);
        let (ct, s2) = ContextS_Seal(aead, s, &aad, &pt).expect("seal");
        let (out, r2) = ContextR_Open(aead, r, &aad, &ct).expect("open");
        assert_secret_seq_eq!(out, pt, U8);
        assert_eq!(s2.2, seq + 1);
        assert_eq!(r2.2, seq + 1);
        // Different counters give different nonces. For these inputs, the
        // ciphertexts also differ.
        assert!(!ct.iter().zip(previous.iter()).all(|(a, b)| a.declassify() == b.declassify()) || previous.len() == 0);
        previous = ct;
    }
}

/// At 2^64 - 2 one more seal succeeds. At 2^64 - 1 seal fails with
/// MessageLimitReachedError after the AEAD, and open with a bad
/// ciphertext fails in the AEAD first.
#[test]
fn context_limit_at_u64_max() {
    let aead = AEAD::AES_128_GCM;
    let aad = ByteSeq::new(0);
    let pt = ByteSeq::from_hex("00");

    let (s, _) = contexts(aead, SEQ_MAX - 1);
    let (_, s2) = ContextS_Seal(aead, s, &aad, &pt).expect("last seal");
    assert_eq!(s2.2, SEQ_MAX);
    assert!(matches!(
        ContextS_Seal(aead, s2, &aad, &pt),
        Err(HpkeError::MessageLimitReachedError)
    ));

    let (_, r) = contexts(aead, SEQ_MAX);
    let bad = ByteSeq::new(17);
    assert!(matches!(ContextR_Open(aead, r, &aad, &bad), Err(HpkeError::CryptoError)));
    let (_, r) = contexts(aead, SEQ_MAX);
    let short = ByteSeq::new(15);
    assert!(matches!(ContextR_Open(aead, r, &aad, &short), Err(HpkeError::OpenError)));
}

/// The nonce is the base nonce xor the big-endian counter.
#[test]
fn compute_nonce_xors_a_nonzero_base() {
    let aead = AEAD::ChaCha20Poly1305;
    let base = ByteSeq::from_hex("ffffffffffffffffffffffff");
    let nonce = ComputeNonce(aead, &base, 0x0102_0304_0506_0708u64);
    assert_secret_seq_eq!(nonce, ByteSeq::from_hex("fffffffffefdfcfbfaf9f8f7"), U8);
    let empty = ComputeNonce(AEAD::Export_only, &ByteSeq::new(0), 5u64);
    assert_eq!(empty.len(), 0);
}

/// Short ciphertexts through the single-shot API: lengths 0 and 15 are
/// OpenError, length 16 (a tag only) reaches the AEAD and fails there.
#[test]
fn single_shot_open_short_ciphertexts() {
    let config = suite(Mode::mode_base, AEAD::ChaCha20Poly1305);
    let (sk_r, pk_r) = keys();
    let info = ByteSeq::new(0);
    let HPKECiphertext(enc, _) =
        HpkeSeal(config, &pk_r, &info, &info, &info, None, None, None, ikm_e()).expect("seal");
    for (len, want_open_error) in [(0usize, true), (15, true), (16, false)] {
        let r = HpkeOpen(
            config,
            &HPKECiphertext(enc.clone(), ByteSeq::new(len)),
            &sk_r,
            &info,
            &info,
            None,
            None,
            None,
        );
        if want_open_error {
            assert!(matches!(r, Err(HpkeError::OpenError)), "len {}", len);
        } else {
            assert!(matches!(r, Err(HpkeError::CryptoError)), "len {}", len);
        }
    }
}

/// The all-zero DH output is rejected on every API that runs the KEM.
#[test]
fn all_zero_dh_on_every_api() {
    let (sk_r, _) = keys();
    let zero = ByteSeq::new(32);
    let info = ByteSeq::new(0);
    for aead in [AEAD::AES_128_GCM, AEAD::ChaCha20Poly1305, AEAD::Export_only] {
        let config = suite(Mode::mode_base, aead);
        assert!(matches!(SetupBaseS(config, &zero, &info, ikm_e()), Err(HpkeError::ValidationError)));
        assert!(matches!(SetupBaseR(config, &zero, &sk_r, &info), Err(HpkeError::ValidationError)));
        assert!(matches!(
            HpkeSeal(config, &zero, &info, &info, &info, None, None, None, ikm_e()),
            Err(HpkeError::ValidationError)
        ));
        assert!(matches!(
            HpkeOpen(config, &HPKECiphertext(zero.clone(), ByteSeq::new(16)), &sk_r, &info, &info, None, None, None),
            Err(HpkeError::ValidationError)
        ));
        assert!(matches!(
            SendExport(config, &zero, &info, &info, 32, None, None, None, ikm_e()),
            Err(HpkeError::ValidationError)
        ));
        assert!(matches!(
            ReceiveExport(config, &HPKECiphertext(zero.clone(), ByteSeq::new(0)), &sk_r, &info, &info, 32, None, None, None),
            Err(HpkeError::ValidationError)
        ));
    }
}

/// Single-shot seal and open with the export-only AEAD return
/// `UnsupportedAlgorithm` after a valid setup.
#[test]
fn single_shot_export_only() {
    let config = suite(Mode::mode_base, AEAD::Export_only);
    let (sk_r, pk_r) = keys();
    let info = ByteSeq::new(0);
    assert!(matches!(
        HpkeSeal(config, &pk_r, &info, &info, &info, None, None, None, ikm_e()),
        Err(HpkeError::UnsupportedAlgorithm)
    ));
    let HPKECiphertext(enc, _) =
        SendExport(config, &pk_r, &info, &info, 32, None, None, None, ikm_e()).expect("export");
    assert!(matches!(
        HpkeOpen(config, &HPKECiphertext(enc, ByteSeq::new(16)), &sk_r, &info, &info, None, None, None),
        Err(HpkeError::UnsupportedAlgorithm)
    ));
}

/// Missing optional arguments become empty byte strings. The error then
/// depends on which argument is missing.
#[test]
fn missing_arguments() {
    let (_, pk_r) = keys();
    let info = ByteSeq::new(0);
    let psk = ByteSeq::from_hex("0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82");
    let psk_id = ByteSeq::from_hex("456e6e796e20447572696e206172616e204d6f726961");
    let aead = AEAD::ChaCha20Poly1305;
    let seal = |mode, p: Option<ByteSeq>, i: Option<ByteSeq>, s: Option<ByteSeq>| {
        HpkeSeal(suite(mode, aead), &pk_r, &info, &info, &info, p, i, s, ikm_e())
    };
    assert!(matches!(seal(Mode::mode_psk, None, None, None), Err(HpkeError::MissingPsk)));
    assert!(matches!(
        seal(Mode::mode_psk, Some(psk.clone()), None, None),
        Err(HpkeError::InconsistentPskInputs)
    ));
    assert!(matches!(
        seal(Mode::mode_psk, None, Some(psk_id.clone()), None),
        Err(HpkeError::InconsistentPskInputs)
    ));
    assert!(matches!(seal(Mode::mode_auth, None, None, None), Err(HpkeError::ValidationError)));
}
