use hacspec_lib::*;
use hpke_errors::*;
use hpke_kem::*;

#[test]
fn self_test() {
    let alg = KEM::DHKEM_X25519_HKDF_SHA256;
    let ikm_r = ByteSeq::from_hex("93c7c22beb0f44ae5582c9197f4d7ec3");
    let rand_s = ByteSeq::from_hex("53dd33701a0486b1a3630e82b20eabf9");

    let (sk_r, pk_r) = DeriveKeyPair(alg, &ikm_r).expect("Error generating key pair");

    let (zz_s, enc) = Encap(alg, &pk_r, rand_s).expect("Error encapsulating");
    let zz_r = Decap(alg, &enc, &sk_r).expect("Error decapsulating");
    assert_secret_seq_eq!(zz_r, zz_s, U8);
}

/// RFC 9180, section 7.1.4, requires the recipient to abort when the X25519
/// output is the all-zero value. This code also checks on the sender side.
/// The public key with u-coordinate 0 is a low-order point, so DH with it
/// gives the all-zero value. Encap (sender) and Decap (recipient) both return
/// `ValidationError`.
#[test]
fn all_zero_dh_is_rejected() {
    let alg = KEM::DHKEM_X25519_HKDF_SHA256;
    let low_order = ByteSeq::new(32);
    let rand_s = ByteSeq::from_hex("53dd33701a0486b1a3630e82b20eabf9");
    let ikm_r = ByteSeq::from_hex("93c7c22beb0f44ae5582c9197f4d7ec3");
    let (sk_r, _pk_r) = DeriveKeyPair(alg, &ikm_r).expect("Error generating key pair");

    assert!(matches!(
        Encap(alg, &low_order, rand_s),
        Err(HpkeError::ValidationError)
    ));
    assert!(matches!(
        Decap(alg, &low_order, &sk_r),
        Err(HpkeError::ValidationError)
    ));
}
