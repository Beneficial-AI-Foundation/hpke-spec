//! Error cases of RFC 9180 that the KAT vectors do not exercise.

use hacspec_lib::*;
use hpke::*;
use hpke_aead::*;
use hpke_errors::*;

const SEQ_MAX: u64 = 0xFFFF_FFFF_FFFF_FFFFu64;

/// RFC 9180, section 5.2: a counter shorter than the nonce must raise an
/// error when it overflows.
#[test]
fn increment_seq_stops_at_u64_max() {
    let aead = AEAD::ChaCha20Poly1305;
    assert!(matches!(IncrementSeq(aead, SEQ_MAX - 1), Ok(s) if s == SEQ_MAX));
    assert!(matches!(
        IncrementSeq(aead, SEQ_MAX),
        Err(HpkeError::MessageLimitReachedError)
    ));
}

/// The nonce encodes all 64 bits of the counter, big-endian, in the last
/// 8 bytes of the 12-byte nonce.
#[test]
fn compute_nonce_encodes_64_bits() {
    let aead = AEAD::AES_128_GCM;
    let base = ByteSeq::new(12);
    let nonce = ComputeNonce(aead, &base, 0x0102_0304_0506_0708u64);
    let expected = ByteSeq::from_hex("000000000102030405060708");
    assert_secret_seq_eq!(nonce, expected, U8);
}

/// A ciphertext shorter than the tag is an `OpenError`, not a panic.
#[test]
fn short_ciphertext_is_an_open_error() {
    for aead in [AEAD::AES_128_GCM, AEAD::ChaCha20Poly1305] {
        let key = ByteSeq::new(Nk(aead));
        let nonce = ByteSeq::new(Nn(aead));
        let aad = ByteSeq::new(0);
        let ct = ByteSeq::new(Nt(aead) - 1);
        assert!(matches!(
            AeadOpen(aead, &key, &nonce, &aad, &ct),
            Err(HpkeError::OpenError)
        ));
    }
}

/// X25519 keys of the wrong length are errors, not panics.
#[test]
fn wrong_key_lengths_are_errors() {
    use hpke_kem::*;
    let alg = KEM::DHKEM_X25519_HKDF_SHA256;
    let ikm = ByteSeq::from_hex("93c7c22beb0f44ae5582c9197f4d7ec3");
    let rand = ByteSeq::from_hex("53dd33701a0486b1a3630e82b20eabf9");
    let (sk, pk) = DeriveKeyPair(alg, &ikm).expect("key pair");
    let short = ByteSeq::new(31);
    let long = ByteSeq::new(33);

    for bad in [&short, &long] {
        assert!(matches!(
            Encap(alg, bad, rand.clone()),
            Err(HpkeError::ValidationError)
        ));
        assert!(matches!(
            Decap(alg, bad, &sk),
            Err(HpkeError::DeserializeError)
        ));
        assert!(matches!(
            Decap(alg, &pk, bad),
            Err(HpkeError::ValidationError)
        ));
    }
}

/// Seal and open with the export-only AEAD are errors, not panics.
#[test]
fn export_only_context_cannot_seal_or_open() {
    let aead = AEAD::Export_only;
    let ctx = || (ByteSeq::new(0), ByteSeq::new(0), 0u64, ByteSeq::new(32));
    let aad = ByteSeq::new(0);
    let msg = ByteSeq::new(16);
    assert!(matches!(
        ContextS_Seal(aead, ctx(), &aad, &msg),
        Err(HpkeError::UnsupportedAlgorithm)
    ));
    assert!(matches!(
        ContextR_Open(aead, ctx(), &aad, &msg),
        Err(HpkeError::UnsupportedAlgorithm)
    ));
}

/// In PSK mode, a missing PSK together with a missing PSK id is a `MissingPsk`
/// error, not a panic.
#[test]
fn missing_psk_is_an_error() {
    use hpke_kdf::KDF;
    use hpke_kem::*;
    let kem = KEM::DHKEM_X25519_HKDF_SHA256;
    let config = HPKEConfig(Mode::mode_psk, kem, KDF::HKDF_SHA256, AEAD::ChaCha20Poly1305);
    let ikm = ByteSeq::from_hex("93c7c22beb0f44ae5582c9197f4d7ec3");
    let rand = ByteSeq::from_hex("53dd33701a0486b1a3630e82b20eabf9");
    let (_sk, pk) = DeriveKeyPair(kem, &ikm).expect("key pair");
    let empty = ByteSeq::new(0);
    assert!(matches!(
        HpkeSeal(config, &pk, &empty, &empty, &empty, None, None, None, rand),
        Err(HpkeError::MissingPsk)
    ));
}

/// In PSK mode, a PSK without a PSK id, or a PSK id without a PSK, is an
/// `InconsistentPskInputs` error, not a panic.
#[test]
fn missing_psk_id_or_psk_alone_is_inconsistent() {
    use hpke_kdf::KDF;
    use hpke_kem::*;
    let kem = KEM::DHKEM_X25519_HKDF_SHA256;
    let config = HPKEConfig(Mode::mode_psk, kem, KDF::HKDF_SHA256, AEAD::ChaCha20Poly1305);
    let ikm = ByteSeq::from_hex("93c7c22beb0f44ae5582c9197f4d7ec3");
    let rand = ByteSeq::from_hex("53dd33701a0486b1a3630e82b20eabf9");
    let (_sk, pk) = DeriveKeyPair(kem, &ikm).expect("key pair");
    let empty = ByteSeq::new(0);
    let value = ByteSeq::from_hex("0102");
    assert!(matches!(
        HpkeSeal(config, &pk, &empty, &empty, &empty, Some(value.clone()), None, None, rand.clone()),
        Err(HpkeError::InconsistentPskInputs)
    ));
    assert!(matches!(
        HpkeSeal(config, &pk, &empty, &empty, &empty, None, Some(value), None, rand),
        Err(HpkeError::InconsistentPskInputs)
    ));
}

/// In auth mode, a missing sender key is a `ValidationError` from `DH`, not a
/// panic and not a ciphertext. A missing key becomes the empty byte string,
/// and `DH` rejects a private key that is not `Nsk` bytes long and, for
/// X25519, a public key that is not `Npk` bytes long.
#[test]
fn missing_sender_key_is_a_validation_error() {
    use hpke_kdf::KDF;
    use hpke_kem::*;
    let ikm = ByteSeq::from_hex("93c7c22beb0f44ae5582c9197f4d7ec3a1b2c3d4e5f60718293a4b5c6d7e8f90");
    let ikm_s = ByteSeq::from_hex("0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0");
    let rand = ByteSeq::from_hex("53dd33701a0486b1a3630e82b20eabf953dd33701a0486b1a3630e82b20eabf9");
    let empty = ByteSeq::new(0);
    for kem in [KEM::DHKEM_X25519_HKDF_SHA256, KEM::DHKEM_P256_HKDF_SHA256] {
        let config = HPKEConfig(Mode::mode_auth, kem, KDF::HKDF_SHA256, AEAD::ChaCha20Poly1305);
        let (sk_r, pk_r) = DeriveKeyPair(kem, &ikm).expect("key pair");
        let (sk_s, _pk_s) = DeriveKeyPair(kem, &ikm_s).expect("key pair");
        assert!(matches!(
            HpkeSeal(config, &pk_r, &empty, &empty, &empty, None, None, None, rand.clone()),
            Err(HpkeError::ValidationError)
        ));
        let ctxt = HpkeSeal(config, &pk_r, &empty, &empty, &empty, None, None, Some(sk_s), rand.clone())
            .expect("seal");
        assert!(matches!(
            HpkeOpen(config, &ctxt, &sk_r, &empty, &empty, None, None, None),
            Err(HpkeError::ValidationError)
        ));
    }
}
