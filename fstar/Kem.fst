module Kem

#set-options "--fuel 0 --ifuel 1 --z3rlimit 15"

open FStar.Mul

open Evercrypt.Cryptolib

open Hacspec.Cryptolib

open Hacspec.Lib

open Hpke.Kdf

open Hpke.Errors

type crypto_result_t = (result byte_seq crypto_error_t)

noeq type kem_t =
| DHKEM_P256_HKDF_SHA256_kem_t : kem_t
| DHKEM_P384_HKDF_SHA384_kem_t : kem_t
| DHKEM_P521_HKDF_SHA512_kem_t : kem_t
| DHKEM_X25519_HKDF_SHA256_kem_t : kem_t
| DHKEM_X448_HKDF_SHA512_kem_t : kem_t

let kem_value (kem_id_0 : kem_t) : uint16 =
  match kem_id_0 with
  | DHKEM_P256_HKDF_SHA256_kem_t -> secret (pub_u16 0x10)
  | DHKEM_P384_HKDF_SHA384_kem_t -> secret (pub_u16 0x11)
  | DHKEM_P521_HKDF_SHA512_kem_t -> secret (pub_u16 0x12)
  | DHKEM_X25519_HKDF_SHA256_kem_t -> secret (pub_u16 0x20)
  | DHKEM_X448_HKDF_SHA512_kem_t -> secret (pub_u16 0x21)

let kdf_for_kem (kem_id_1 : kem_t) : kdf_t =
  match kem_id_1 with
  | DHKEM_P256_HKDF_SHA256_kem_t -> HKDF_SHA256_kdf_t
  | DHKEM_P384_HKDF_SHA384_kem_t -> HKDF_SHA384_kdf_t
  | DHKEM_P521_HKDF_SHA512_kem_t -> HKDF_SHA512_kdf_t
  | DHKEM_X25519_HKDF_SHA256_kem_t -> HKDF_SHA256_kdf_t
  | DHKEM_X448_HKDF_SHA512_kem_t -> HKDF_SHA512_kdf_t

let kem_to_named_group (alg_2 : kem_t) : named_group_t =
  match alg_2 with
  | DHKEM_P256_HKDF_SHA256_kem_t -> Secp256r1_named_group_t
  | DHKEM_P384_HKDF_SHA384_kem_t -> Secp384r1_named_group_t
  | DHKEM_P521_HKDF_SHA512_kem_t -> Secp521r1_named_group_t
  | DHKEM_X25519_HKDF_SHA256_kem_t -> X25519_named_group_t
  | DHKEM_X448_HKDF_SHA512_kem_t -> X448_named_group_t

let nsecret (kem_id_3 : kem_t) : uint_size =
  match kem_id_3 with
  | DHKEM_P256_HKDF_SHA256_kem_t -> usize 32
  | DHKEM_P384_HKDF_SHA384_kem_t -> usize 48
  | DHKEM_P521_HKDF_SHA512_kem_t -> usize 64
  | DHKEM_X25519_HKDF_SHA256_kem_t -> usize 32
  | DHKEM_X448_HKDF_SHA512_kem_t -> usize 64

let nenc (kem_id_4 : kem_t) : uint_size =
  match kem_id_4 with
  | DHKEM_P256_HKDF_SHA256_kem_t -> usize 65
  | DHKEM_P384_HKDF_SHA384_kem_t -> usize 97
  | DHKEM_P521_HKDF_SHA512_kem_t -> usize 133
  | DHKEM_X25519_HKDF_SHA256_kem_t -> usize 32
  | DHKEM_X448_HKDF_SHA512_kem_t -> usize 56

let nsk (kem_id_5 : kem_t) : uint_size =
  match kem_id_5 with
  | DHKEM_P256_HKDF_SHA256_kem_t -> usize 32
  | DHKEM_P384_HKDF_SHA384_kem_t -> usize 48
  | DHKEM_P521_HKDF_SHA512_kem_t -> usize 66
  | DHKEM_X25519_HKDF_SHA256_kem_t -> usize 32
  | DHKEM_X448_HKDF_SHA512_kem_t -> usize 56

let npk (kem_id_6 : kem_t) : uint_size =
  match kem_id_6 with
  | DHKEM_P256_HKDF_SHA256_kem_t -> usize 65
  | DHKEM_P384_HKDF_SHA384_kem_t -> usize 97
  | DHKEM_P521_HKDF_SHA512_kem_t -> usize 133
  | DHKEM_X25519_HKDF_SHA256_kem_t -> usize 32
  | DHKEM_X448_HKDF_SHA512_kem_t -> usize 56

let ndh (kem_id_7 : kem_t) : uint_size =
  match kem_id_7 with
  | DHKEM_P256_HKDF_SHA256_kem_t -> usize 32
  | DHKEM_P384_HKDF_SHA384_kem_t -> usize 48
  | DHKEM_P521_HKDF_SHA512_kem_t -> usize 66
  | DHKEM_X25519_HKDF_SHA256_kem_t -> usize 32
  | DHKEM_X448_HKDF_SHA512_kem_t -> usize 56

type private_key_t = byte_seq

type public_key_t = byte_seq

type key_pair_t = (private_key_t & public_key_t)

type shared_secret_t = byte_seq

type serialized_public_key_t = byte_seq

type randomness_t = byte_seq

type encap_result_t = (
  result (shared_secret_t & serialized_public_key_t) hpke_error_t)

let dkp_prk_label () : byte_seq =
  array_from_list (
    let l =
      [
        secret (pub_u8 0x64);
        secret (pub_u8 0x6b);
        secret (pub_u8 0x70);
        secret (pub_u8 0x5f);
        secret (pub_u8 0x70);
        secret (pub_u8 0x72);
        secret (pub_u8 0x6b)
      ]
    in assert_norm (List.Tot.length l == 7); l)

let eae_prk_label () : byte_seq =
  array_from_list (
    let l =
      [
        secret (pub_u8 0x65);
        secret (pub_u8 0x61);
        secret (pub_u8 0x65);
        secret (pub_u8 0x5f);
        secret (pub_u8 0x70);
        secret (pub_u8 0x72);
        secret (pub_u8 0x6b)
      ]
    in assert_norm (List.Tot.length l == 7); l)

let sk_label () : byte_seq =
  array_from_list (
    let l =
      [secret (pub_u8 0x73); secret (pub_u8 0x6b)]
    in assert_norm (List.Tot.length l == 2); l)

let candidate_label () : byte_seq =
  array_from_list (
    let l =
      [
        secret (pub_u8 0x63);
        secret (pub_u8 0x61);
        secret (pub_u8 0x6e);
        secret (pub_u8 0x64);
        secret (pub_u8 0x69);
        secret (pub_u8 0x64);
        secret (pub_u8 0x61);
        secret (pub_u8 0x74);
        secret (pub_u8 0x65)
      ]
    in assert_norm (List.Tot.length l == 9); l)

let shared_secret_label () : byte_seq =
  array_from_list (
    let l =
      [
        secret (pub_u8 0x73);
        secret (pub_u8 0x68);
        secret (pub_u8 0x61);
        secret (pub_u8 0x72);
        secret (pub_u8 0x65);
        secret (pub_u8 0x64);
        secret (pub_u8 0x5f);
        secret (pub_u8 0x73);
        secret (pub_u8 0x65);
        secret (pub_u8 0x63);
        secret (pub_u8 0x72);
        secret (pub_u8 0x65);
        secret (pub_u8 0x74)
      ]
    in assert_norm (List.Tot.length l == 13); l)

let empty () : byte_seq =
  seq_new_ (secret (pub_u8 0x0)) (usize 0)

let suite_id (alg_8 : kem_t) : byte_seq =
  seq_concat (
    array_from_list (
      let l =
        [secret (pub_u8 0x4b); secret (pub_u8 0x45); secret (pub_u8 0x4d)]
      in assert_norm (List.Tot.length l == 3); l)) (
    uint16_to_be_bytes (kem_value (alg_8)))

let shared_secret_from_dh (alg_9 : kem_t) (secret_10 : byte_seq) : byte_seq =
  match alg_9 with
  | DHKEM_P256_HKDF_SHA256_kem_t -> seq_into_slice (secret_10) (usize 0) (
    ndh (alg_9))
  | DHKEM_P384_HKDF_SHA384_kem_t -> seq_into_slice (secret_10) (usize 0) (
    ndh (alg_9))
  | DHKEM_P521_HKDF_SHA512_kem_t -> seq_into_slice (secret_10) (usize 0) (
    ndh (alg_9))
  | DHKEM_X25519_HKDF_SHA256_kem_t -> secret_10
  | DHKEM_X448_HKDF_SHA512_kem_t -> secret_10

let is_x_curve (alg_11 : kem_t) : bool =
  match alg_11 with
  | DHKEM_P256_HKDF_SHA256_kem_t -> false
  | DHKEM_P384_HKDF_SHA384_kem_t -> false
  | DHKEM_P521_HKDF_SHA512_kem_t -> false
  | DHKEM_X25519_HKDF_SHA256_kem_t -> true
  | DHKEM_X448_HKDF_SHA512_kem_t -> true

let all_zero (x_12 : byte_seq) : bool =
  let zero_13 : bool =
    true
  in
  let (zero_13) =
    foldi (usize 0) (seq_len (x_12)) (fun i_14 (zero_13) ->
      let (zero_13) =
        if not (
          uint8_equal (seq_index (x_12) (i_14)) (
            secret (pub_u8 0x0))) then begin
          let zero_13 =
            false
          in
          (zero_13)
        end else begin (zero_13)
        end
      in
      (zero_13))
    (zero_13)
  in
  zero_13

let dh
  (alg_15 : kem_t)
  (sk_16 : private_key_t)
  (pk_17 : public_key_t)
  : (result shared_secret_t hpke_error_t) =
  if (
    ((seq_len (sk_16)) <> (nsk (alg_15))) || (
      (is_x_curve (alg_15)) && ((seq_len (pk_17)) <> (npk (alg_15))))) then (
    Err (ValidationError_hpke_error_t)) else (
    match ecdh (kem_to_named_group (alg_15)) (sk_16) (pk_17) with
    | Ok secret_18 -> if (
      (is_x_curve (alg_15)) && (all_zero (secret_18))) then (
      Err (ValidationError_hpke_error_t)) else (
      Ok (shared_secret_from_dh (alg_15) (secret_18)))
    | Err _ -> Err (ValidationError_hpke_error_t))

let pk
  (alg_19 : kem_t)
  (sk_20 : private_key_t)
  : (result public_key_t hpke_error_t) =
  match secret_to_public (kem_to_named_group (alg_19)) (sk_20) with
  | Ok pk_21 -> Ok (pk_21)
  | Err _ -> Err (ValidationError_hpke_error_t)

let nist_curve_to_uncompressed (pk_22 : public_key_t) : public_key_t =
  let out_23 : seq uint8 =
    seq_new_ (secret (pub_u8 0x0)) (usize 1)
  in
  let out_23 =
    seq_upd out_23 (usize 0) (secret (pub_u8 0x4))
  in
  seq_concat (out_23) (pk_22)

let serialize_public_key
  (alg_24 : kem_t)
  (pk_25 : public_key_t)
  : public_key_t =
  match alg_24 with
  | DHKEM_P256_HKDF_SHA256_kem_t -> nist_curve_to_uncompressed (pk_25)
  | DHKEM_P384_HKDF_SHA384_kem_t -> nist_curve_to_uncompressed (pk_25)
  | DHKEM_P521_HKDF_SHA512_kem_t -> nist_curve_to_uncompressed (pk_25)
  | DHKEM_X25519_HKDF_SHA256_kem_t -> seq_clone (pk_25)
  | DHKEM_X448_HKDF_SHA512_kem_t -> seq_clone (pk_25)

let nist_curve_from_uncompressed
  (alg_26 : kem_t)
  (pk_27 : public_key_t)
  : hpke_byte_seq_result_t =
  match parse_public_key (kem_to_named_group (alg_26)) (pk_27) with
  | Ok pk_28 -> Ok (pk_28)
  | Err _ -> Err (DeserializeError_hpke_error_t)

let x_curve_from_bytes
  (alg_29 : kem_t)
  (enc_30 : byte_seq)
  : hpke_byte_seq_result_t =
  if ((seq_len (enc_30)) = (npk (alg_29))) then (Ok (seq_clone (enc_30))) else (
    Err (DeserializeError_hpke_error_t))

let deserialize_public_key
  (alg_31 : kem_t)
  (enc_32 : byte_seq)
  : hpke_byte_seq_result_t =
  match alg_31 with
  | DHKEM_P256_HKDF_SHA256_kem_t -> nist_curve_from_uncompressed (alg_31) (
    enc_32)
  | DHKEM_P384_HKDF_SHA384_kem_t -> nist_curve_from_uncompressed (alg_31) (
    enc_32)
  | DHKEM_P521_HKDF_SHA512_kem_t -> nist_curve_from_uncompressed (alg_31) (
    enc_32)
  | DHKEM_X25519_HKDF_SHA256_kem_t -> x_curve_from_bytes (alg_31) (enc_32)
  | DHKEM_X448_HKDF_SHA512_kem_t -> x_curve_from_bytes (alg_31) (enc_32)

let extract_and_expand
  (alg_33 : kem_t)
  (suite_id_34 : byte_seq)
  (dh_35 : shared_secret_t)
  (kem_context_36 : byte_seq)
  : hpke_byte_seq_result_t =
  let kdf_37 : kdf_t =
    kdf_for_kem (alg_33)
  in
  match (
    labeled_extract (kdf_37) (suite_id_34) (empty ()) (eae_prk_label ()) (
      dh_35)) with
  | Err x -> Err x
  | Ok  eae_prk_38 : seq uint8 ->
    labeled_expand (kdf_37) (suite_id_34) (eae_prk_38) (
      shared_secret_label ()) (kem_context_36) (nsecret (alg_33))

let iint2_osp (counter_39 : uint_size) : byte_seq =
  let bytes_40 : seq uint8 =
    seq_new_ (secret (pub_u8 0x0)) (usize 1)
  in
  let bytes_40 =
    seq_upd bytes_40 (usize 0) (secret (pub_u8 (counter_39)))
  in
  bytes_40

let derive_key_pair_x
  (alg_41 : kem_t)
  (ikm_42 : input_key_material_t)
  : (result key_pair_t hpke_error_t) =
  let suite_id_43 : seq uint8 =
    suite_id (alg_41)
  in
  let kdf_44 : kdf_t =
    kdf_for_kem (alg_41)
  in
  match (
    labeled_extract (kdf_44) (suite_id_43) (empty ()) (dkp_prk_label ()) (
      ikm_42)) with
  | Err x -> Err x
  | Ok  dkp_prk_45 : seq uint8 ->
    match (
      labeled_expand (kdf_44) (suite_id_43) (dkp_prk_45) (sk_label ()) (
        empty ()) (nsk (alg_41))) with
    | Err x -> Err x
    | Ok  sk_46 : seq uint8 ->
      match secret_to_public (kem_to_named_group (alg_41)) (sk_46) with
      | Ok pk_47 -> Ok ((sk_46, seq_from_seq (pk_47)))
      | Err _ -> Err (CryptoError_hpke_error_t)

let derive_key_pair
  (alg_48 : kem_t)
  (ikm_49 : input_key_material_t)
  : (result key_pair_t hpke_error_t) =
  let suite_id_50 : seq uint8 =
    suite_id (alg_48)
  in
  let kdf_51 : kdf_t =
    kdf_for_kem (alg_48)
  in
  match (
    labeled_extract (kdf_51) (suite_id_50) (empty ()) (dkp_prk_label ()) (
      ikm_49)) with
  | Err x -> Err x
  | Ok  dkp_prk_52 : seq uint8 ->
    let named_group_53 : named_group_t =
      kem_to_named_group (alg_48)
    in
    let sk_54 : seq uint8 =
      seq_new_ (secret (pub_u8 0x0)) (usize 0)
    in
    match (
      if ((alg_48) = (DHKEM_X25519_HKDF_SHA256_kem_t)) || (
        (alg_48) = (DHKEM_X448_HKDF_SHA512_kem_t)) then begin
        match (
          labeled_expand (kdf_51) (suite_id_50) (dkp_prk_52) (sk_label ()) (
            empty ()) (usize 32)) with
        | Err x -> Err x
        | Ok  sk_54 ->
          Ok ((sk_54))
      end else begin
        let bitmask_55 : uint8 =
          secret (pub_u8 0xff)
        in
        let (bitmask_55) =
          if (alg_48) = (DHKEM_P521_HKDF_SHA512_kem_t) then begin
            let bitmask_55 =
              secret (pub_u8 0x1)
            in
            (bitmask_55)
          end else begin (bitmask_55)
          end
        in
        match (
          foldi_result (usize 0) (usize 256) (fun counter_56 (sk_54) ->
            match (
              if (seq_len (sk_54)) = (usize 0) then begin
                match (
                  labeled_expand (kdf_51) (suite_id_50) (dkp_prk_52) (
                    candidate_label ()) (iint2_osp (counter_56)) (
                    usize 32)) with
                | Err x -> Err x
                | Ok  bytes_57 : seq uint8 ->
                  let bytes_57 =
                    seq_upd bytes_57 (usize 0) (
                      (seq_index (bytes_57) (usize 0)) &. (bitmask_55))
                  in
                  let (sk_54) =
                    if valid_private_key (named_group_53) (bytes_57) then begin
                      let sk_54 =
                        bytes_57
                      in
                      (sk_54)
                    end else begin (sk_54)
                    end
                  in
                  Ok ((sk_54))
              end else begin Ok ((sk_54))
              end) with
            | Err x -> Err x
            | Ok  (sk_54) ->
              Ok ((sk_54)))
          (sk_54)) with
        | Err x -> Err x
        | Ok  (sk_54) ->
          Ok ((sk_54))
      end) with
    | Err x -> Err x
    | Ok  (sk_54) ->
      if ((seq_len (sk_54)) = (usize 0)) then (
        Err (DeriveKeyPairError_hpke_error_t)) else (
        match secret_to_public (named_group_53) (sk_54) with
        | Ok pk_58 -> Ok ((sk_54, seq_from_seq (pk_58)))
        | Err _ -> Err (CryptoError_hpke_error_t))

let generate_key_pair
  (alg_59 : kem_t)
  (randomness_60 : randomness_t)
  : (result key_pair_t hpke_error_t) =
  derive_key_pair (alg_59) (randomness_60)

let encap
  (alg_61 : kem_t)
  (pk_r_62 : public_key_t)
  (randomness_63 : randomness_t)
  : encap_result_t =
  match (generate_key_pair (alg_61) (randomness_63)) with
  | Err x -> Err x
  | Ok  (sk_e_64, pk_e_65) : key_pair_t ->
    match (dh (alg_61) (sk_e_64) (pk_r_62)) with
    | Err x -> Err x
    | Ok  dh_66 : shared_secret_t ->
      let enc_67 : seq uint8 =
        serialize_public_key (alg_61) (pk_e_65)
      in
      let pk_rm_68 : seq uint8 =
        serialize_public_key (alg_61) (pk_r_62)
      in
      let kem_context_69 : seq uint8 =
        seq_concat (enc_67) (pk_rm_68)
      in
      match (
        extract_and_expand (alg_61) (suite_id (alg_61)) (dh_66) (
          kem_context_69)) with
      | Err x -> Err x
      | Ok  shared_secret_70 : seq uint8 ->
        Ok ((shared_secret_70, enc_67))

let decap
  (alg_71 : kem_t)
  (enc_72 : byte_seq)
  (sk_r_73 : private_key_t)
  : (result shared_secret_t hpke_error_t) =
  match (deserialize_public_key (alg_71) (enc_72)) with
  | Err x -> Err x
  | Ok  pk_e_74 : seq uint8 ->
    match (dh (alg_71) (sk_r_73) (pk_e_74)) with
    | Err x -> Err x
    | Ok  dh_75 : shared_secret_t ->
      match (pk (alg_71) (sk_r_73)) with
      | Err x -> Err x
      | Ok  pk_r_76 : public_key_t ->
        let pk_rm_77 : seq uint8 =
          serialize_public_key (alg_71) (pk_r_76)
        in
        let kem_context_78 : seq uint8 =
          seq_concat (enc_72) (pk_rm_77)
        in
        extract_and_expand (alg_71) (suite_id (alg_71)) (dh_75) (kem_context_78)

let auth_encap
  (alg_79 : kem_t)
  (pk_r_80 : public_key_t)
  (sk_s_81 : private_key_t)
  (randomness_82 : randomness_t)
  : encap_result_t =
  match (generate_key_pair (alg_79) (randomness_82)) with
  | Err x -> Err x
  | Ok  (sk_e_83, pk_e_84) : key_pair_t ->
    match (dh (alg_79) (sk_e_83) (pk_r_80)) with
    | Err x -> Err x
    | Ok  dh_e_85 : shared_secret_t ->
      match (dh (alg_79) (sk_s_81) (pk_r_80)) with
      | Err x -> Err x
      | Ok  dh_s_86 : shared_secret_t ->
        let dh_87 : seq uint8 =
          seq_concat_owned (dh_e_85) (dh_s_86)
        in
        let enc_88 : seq uint8 =
          serialize_public_key (alg_79) (pk_e_84)
        in
        let pk_rm_89 : seq uint8 =
          serialize_public_key (alg_79) (pk_r_80)
        in
        match (pk (alg_79) (sk_s_81)) with
        | Err x -> Err x
        | Ok  pk_s_90 : public_key_t ->
          let pk_sm_91 : seq uint8 =
            serialize_public_key (alg_79) (pk_s_90)
          in
          let kem_context_92 : seq uint8 =
            seq_concat_owned (seq_concat (enc_88) (pk_rm_89)) (pk_sm_91)
          in
          match (
            extract_and_expand (alg_79) (suite_id (alg_79)) (dh_87) (
              kem_context_92)) with
          | Err x -> Err x
          | Ok  shared_secret_93 : seq uint8 ->
            Ok ((shared_secret_93, enc_88))

let auth_decap
  (alg_94 : kem_t)
  (enc_95 : byte_seq)
  (sk_r_96 : private_key_t)
  (pk_s_97 : public_key_t)
  : (result shared_secret_t hpke_error_t) =
  match (deserialize_public_key (alg_94) (enc_95)) with
  | Err x -> Err x
  | Ok  pk_e_98 : seq uint8 ->
    match (dh (alg_94) (sk_r_96) (pk_e_98)) with
    | Err x -> Err x
    | Ok  dh_e_99 : shared_secret_t ->
      match (dh (alg_94) (sk_r_96) (pk_s_97)) with
      | Err x -> Err x
      | Ok  dh_s_100 : shared_secret_t ->
        let dh_101 : seq uint8 =
          seq_concat_owned (dh_e_99) (dh_s_100)
        in
        match (pk (alg_94) (sk_r_96)) with
        | Err x -> Err x
        | Ok  pk_r_102 : public_key_t ->
          let pk_rm_103 : seq uint8 =
            serialize_public_key (alg_94) (pk_r_102)
          in
          let pk_sm_104 : seq uint8 =
            serialize_public_key (alg_94) (pk_s_97)
          in
          let kem_context_105 : seq uint8 =
            seq_concat_owned (seq_concat (enc_95) (pk_rm_103)) (pk_sm_104)
          in
          extract_and_expand (alg_94) (suite_id (alg_94)) (dh_101) (
            kem_context_105)

