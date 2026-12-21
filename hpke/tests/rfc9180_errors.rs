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
