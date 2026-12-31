//! Single-shot `HpkeSeal` and `HpkeOpen` call `ContextS_Seal` and
//! `ContextR_Open` on the context of the setup (RFC 9180, section 6.1).
//! Before, they called `AeadSeal` and `AeadOpen` directly with the base
//! nonce. These tests run the old code next to the new code, for every mode
//! and every AEAD, and compare the results: the same bytes, or the same
//! error variant.

use hacspec_lib::*;
use hpke::*;
use hpke_aead::*;
use hpke_errors::*;
use hpke_kdf::KDF;
use hpke_kem::*;

const KEM_ID: KEM = KEM::DHKEM_X25519_HKDF_SHA256;
const AEADS: [AEAD; 4] = [
    AEAD::AES_128_GCM,
    AEAD::AES_256_GCM,
    AEAD::ChaCha20Poly1305,
    AEAD::Export_only,
];
const MODES: [Mode; 4] = [Mode::mode_base, Mode::mode_psk, Mode::mode_auth, Mode::mode_auth_psk];

fn bytes(s: &ByteSeq) -> Vec<u8> {
    s.iter().map(|b| b.declassify()).collect()
}

fn or_empty(x: &Option<ByteSeq>) -> ByteSeq {
    x.clone().unwrap_or(ByteSeq::new(0))
}

/// The old `HpkeSeal`: setup, then `AeadSeal` with the base nonce.
fn old_seal(
    config: HPKEConfig,
    pk_r: &ByteSeq,
    info: &ByteSeq,
    aad: &ByteSeq,
    pt: &ByteSeq,
    psk: &Option<ByteSeq>,
    psk_id: &Option<ByteSeq>,
    sk_s: &Option<ByteSeq>,
    rand: ByteSeq,
) -> Result<(Vec<u8>, Vec<u8>), HpkeError> {
    let HPKEConfig(mode, _, _, aead) = config;
    let (enc, (key, nonce, _, _)) = match mode {
        Mode::mode_base => SetupBaseS(config, pk_r, info, rand),
        Mode::mode_psk => SetupPSKS(config, pk_r, info, &or_empty(psk), &or_empty(psk_id), rand),
        Mode::mode_auth => SetupAuthS(config, pk_r, info, &or_empty(sk_s), rand),
        Mode::mode_auth_psk => SetupAuthPSKS(
            config,
            pk_r,
            info,
            &or_empty(psk),
            &or_empty(psk_id),
            &or_empty(sk_s),
            rand,
        ),
    }?;
    let ct = AeadSeal(aead, &key, &nonce, aad, pt)?;
    Ok((bytes(&enc), bytes(&ct)))
}

/// The old `HpkeOpen`: setup, then `AeadOpen` with the base nonce.
fn old_open(
    config: HPKEConfig,
    enc: &ByteSeq,
    ct: &ByteSeq,
    sk_r: &ByteSeq,
    info: &ByteSeq,
    aad: &ByteSeq,
    psk: &Option<ByteSeq>,
    psk_id: &Option<ByteSeq>,
    pk_s: &Option<ByteSeq>,
) -> Result<Vec<u8>, HpkeError> {
    let HPKEConfig(mode, _, _, aead) = config;
    let (key, nonce, _, _) = match mode {
        Mode::mode_base => SetupBaseR(config, enc, sk_r, info),
        Mode::mode_psk => SetupPSKR(config, enc, sk_r, info, &or_empty(psk), &or_empty(psk_id)),
        Mode::mode_auth => SetupAuthR(config, enc, sk_r, info, &or_empty(pk_s)),
        Mode::mode_auth_psk => SetupAuthPSKR(
            config,
            enc,
            sk_r,
            info,
            &or_empty(psk),
            &or_empty(psk_id),
            &or_empty(pk_s),
        ),
    }?;
    Ok(bytes(&AeadOpen(aead, &key, &nonce, aad, ct)?))
}

fn new_seal(
    config: HPKEConfig,
    pk_r: &ByteSeq,
    info: &ByteSeq,
    aad: &ByteSeq,
    pt: &ByteSeq,
    psk: &Option<ByteSeq>,
    psk_id: &Option<ByteSeq>,
    sk_s: &Option<ByteSeq>,
    rand: ByteSeq,
) -> Result<(Vec<u8>, Vec<u8>), HpkeError> {
    HpkeSeal(config, pk_r, info, aad, pt, psk.clone(), psk_id.clone(), sk_s.clone(), rand)
        .map(|HPKECiphertext(enc, ct)| (bytes(&enc), bytes(&ct)))
}

fn new_open(
    config: HPKEConfig,
    enc: &ByteSeq,
    ct: &ByteSeq,
    sk_r: &ByteSeq,
    info: &ByteSeq,
    aad: &ByteSeq,
    psk: &Option<ByteSeq>,
    psk_id: &Option<ByteSeq>,
    pk_s: &Option<ByteSeq>,
) -> Result<Vec<u8>, HpkeError> {
    let ctxt = HPKECiphertext(enc.clone(), ct.clone());
    HpkeOpen(config, &ctxt, sk_r, info, aad, psk.clone(), psk_id.clone(), pk_s.clone())
        .map(|pt| bytes(&pt))
}

struct Keys {
    sk_r: ByteSeq,
    pk_r: ByteSeq,
    sk_s: ByteSeq,
    pk_s: ByteSeq,
    rand: ByteSeq,
}

fn keys() -> Keys {
    let (sk_r, pk_r) =
        DeriveKeyPair(KEM_ID, &ByteSeq::from_hex("93c7c22beb0f44ae5582c9197f4d7ec3")).unwrap();
    let (sk_s, pk_s) =
        DeriveKeyPair(KEM_ID, &ByteSeq::from_hex("0102030405060708090a0b0c0d0e0f10")).unwrap();
    let rand = ByteSeq::from_hex("53dd33701a0486b1a3630e82b20eabf953dd33701a0486b1a3630e82b20eabf9");
    Keys { sk_r, pk_r, sk_s, pk_s, rand }
}

/// The result of an AEAD call with this AEAD, for any valid input: the
/// crypto library implements only AES-128-GCM and ChaCha20-Poly1305, and the
/// export-only AEAD has no `Seal` and `Open`.
fn expected_aead_result(aead: AEAD) -> Result<(), HpkeError> {
    match aead {
        AEAD::AES_128_GCM | AEAD::ChaCha20Poly1305 => Ok(()),
        AEAD::AES_256_GCM => Err(HpkeError::CryptoError),
        AEAD::Export_only => Err(HpkeError::UnsupportedAlgorithm),
    }
}

/// The optional inputs that each mode needs: PSK, PSK id, sender key.
fn mode_inputs(mode: Mode, k: &Keys) -> (Option<ByteSeq>, Option<ByteSeq>, Option<ByteSeq>, Option<ByteSeq>) {
    let psk = Some(ByteSeq::from_hex("0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82"));
    let psk_id = Some(ByteSeq::from_hex("456e6e796e20447572696e206172616e204d6f726961"));
    match mode {
        Mode::mode_base => (None, None, None, None),
        Mode::mode_psk => (psk, psk_id, None, None),
        Mode::mode_auth => (None, None, Some(k.sk_s.clone()), Some(k.pk_s.clone())),
        Mode::mode_auth_psk => (psk, psk_id, Some(k.sk_s.clone()), Some(k.pk_s.clone())),
    }
}

/// Seal: the old and the new code return the same `enc` and ciphertext, or
/// the same error, in every mode, for every AEAD and several plaintexts.
#[test]
fn seal_matches_the_old_shortcut() {
    let k = keys();
    let info = ByteSeq::from_hex("4f6465206f6e2061204772656369616e2055726e");
    for mode in MODES {
        let (psk, psk_id, sk_s, _) = mode_inputs(mode, &k);
        for aead in AEADS {
            let config = HPKEConfig(mode, KEM_ID, KDF::HKDF_SHA256, aead);
            for (aad, pt) in [
                (ByteSeq::new(0), ByteSeq::new(0)),
                (ByteSeq::from_hex("436f756e742d30"), ByteSeq::from_hex("4265617574792069732074727574682c")),
            ] {
                let old = old_seal(config, &k.pk_r, &info, &aad, &pt, &psk, &psk_id, &sk_s, k.rand.clone());
                let new = new_seal(config, &k.pk_r, &info, &aad, &pt, &psk, &psk_id, &sk_s, k.rand.clone());
                assert_eq!(old, new, "mode {:?}, aead {:?}", mode as u8, aead as u8);
                assert_eq!(new.map(|_| ()), expected_aead_result(aead), "mode {:?}, aead {:?}", mode as u8, aead as u8);
            }
        }
    }
}

/// Open: the old and the new code return the same plaintext or the same
/// error, for a valid ciphertext, a ciphertext with a changed byte, wrong
/// AAD, and ciphertexts of length 0, 1, 15, 16 and 17. The valid ciphertext
/// opens to the plaintext, and the export-only AEAD fails on every input.
#[test]
fn open_matches_the_old_shortcut() {
    let k = keys();
    let info = ByteSeq::from_hex("4f6465206f6e2061204772656369616e2055726e");
    let aad = ByteSeq::from_hex("436f756e742d30");
    let pt = ByteSeq::from_hex("4265617574792069732074727574682c");
    for mode in MODES {
        let (psk, psk_id, sk_s, pk_s) = mode_inputs(mode, &k);
        for aead in AEADS {
            let config = HPKEConfig(mode, KEM_ID, KDF::HKDF_SHA256, aead);
            let (enc, valid) = match HpkeSeal(
                config, &k.pk_r, &info, &aad, &pt, psk.clone(), psk_id.clone(), sk_s.clone(), k.rand.clone(),
            ) {
                Ok(HPKECiphertext(enc, ct)) => (enc, Some(ct)),
                Err(_) => (Encap(KEM_ID, &k.pk_r, k.rand.clone()).unwrap().1, None),
            };
            assert_eq!(valid.is_some(), expected_aead_result(aead).is_ok(), "mode {:?}, aead {:?}", mode as u8, aead as u8);
            let mut cts: Vec<ByteSeq> = [0usize, 1, 15, 16, 17].iter().map(|n| ByteSeq::new(*n)).collect();
            if let Some(ct) = valid {
                assert_eq!(
                    old_open(config, &enc, &ct, &k.sk_r, &info, &aad, &psk, &psk_id, &pk_s),
                    Ok(bytes(&pt)),
                    "mode {:?}, aead {:?}",
                    mode as u8,
                    aead as u8,
                );
                let mut changed = ct.clone();
                changed[0] = changed[0] ^ U8(1);
                cts.push(ct);
                cts.push(changed);
            }
            let wrong_aad = ByteSeq::from_hex("00");
            for ct in &cts {
                for a in [&aad, &wrong_aad] {
                    let old = old_open(config, &enc, ct, &k.sk_r, &info, a, &psk, &psk_id, &pk_s);
                    let new = new_open(config, &enc, ct, &k.sk_r, &info, a, &psk, &psk_id, &pk_s);
                    assert_eq!(old, new, "mode {:?}, aead {:?}, ct len {}", mode as u8, aead as u8, ct.len());
                    if aead == AEAD::Export_only {
                        assert_eq!(new, Err(HpkeError::UnsupportedAlgorithm), "mode {:?}", mode as u8);
                    }
                }
            }
        }
    }
}

/// Setup errors come first and are the same: a public key of the wrong
/// length, an `enc` of the wrong length, and a PSK mode call without a PSK.
#[test]
fn setup_errors_match_the_old_shortcut() {
    let k = keys();
    let info = ByteSeq::new(0);
    let aad = ByteSeq::new(0);
    let pt = ByteSeq::new(4);
    let short = ByteSeq::new(31);
    for aead in AEADS {
        let base = HPKEConfig(Mode::mode_base, KEM_ID, KDF::HKDF_SHA256, aead);
        let psk_cfg = HPKEConfig(Mode::mode_psk, KEM_ID, KDF::HKDF_SHA256, aead);
        let none = None;
        for (config, pk) in [(base, &short), (psk_cfg, &k.pk_r)] {
            let old = old_seal(config, pk, &info, &aad, &pt, &none, &none, &none, k.rand.clone());
            let new = new_seal(config, pk, &info, &aad, &pt, &none, &none, &none, k.rand.clone());
            assert!(old.is_err());
            assert_eq!(old, new, "aead {:?}", aead as u8);
        }
        let ct = ByteSeq::new(32);
        let old = old_open(base, &short, &ct, &k.sk_r, &info, &aad, &none, &none, &none);
        let new = new_open(base, &short, &ct, &k.sk_r, &info, &aad, &none, &none, &none);
        assert!(old.is_err());
        assert_eq!(old, new, "aead {:?}", aead as u8);
    }
}
