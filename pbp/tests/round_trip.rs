//! Keys and signatures survive ASCII armor, and verify only what they signed.
#![cfg(feature = "dalek")]

use ed25519_dalek::SigningKey;
use pbp::{KeyFlags, PgpKey, PgpSig, SigType};
use sha2::{Digest, Sha256, Sha512};

const DATA: &[u8] = b"How will I ever get out of this labyrinth?";

fn signed() -> (PgpKey, PgpSig) {
    let secret = SigningKey::from_bytes(&[3; 32]);
    let key = PgpKey::from_dalek::<Sha256, Sha512>(&secret, KeyFlags::SIGN, 0, "test");
    let sig = PgpSig::from_dalek::<Sha256, Sha512>(
        &secret,
        DATA,
        key.fingerprint(),
        SigType::BinaryDocument,
        0,
    );
    (key, sig)
}

fn verifies(sig: &PgpSig, key: &ed25519_dalek::VerifyingKey, data: &[u8]) -> bool {
    sig.verify_dalek::<Sha256, Sha512, _>(key, |h| h.input(data))
}

#[test]
fn armor_round_trips() {
    let (key, sig) = signed();
    assert_eq!(PgpKey::from_ascii_armor(&key.to_string()).unwrap(), key);
    assert_eq!(PgpSig::from_ascii_armor(&sig.to_string()).unwrap(), sig);
}

#[test]
fn parsed_signature_verifies_only_its_data_and_key() {
    let (key, sig) = signed();
    let key = PgpKey::from_ascii_armor(&key.to_string()).unwrap();
    let sig = PgpSig::from_ascii_armor(&sig.to_string()).unwrap();
    let public = key.to_dalek().unwrap();
    let other = SigningKey::from_bytes(&[4; 32]).verifying_key();

    assert_eq!(sig.fingerprint(), key.fingerprint());
    assert!(verifies(&sig, &public, DATA));
    assert!(!verifies(&sig, &public, b"another message"));
    assert!(!verifies(&sig, &other, DATA));
}

/// A key and signature that GnuPG made.
#[test]
fn verifies_the_gnupg_fixtures() {
    let key = PgpKey::from_ascii_armor(include_str!("../examples/props/key.txt")).unwrap();
    let sig = PgpSig::from_ascii_armor(include_str!("../examples/props/sig.txt")).unwrap();
    let data = include_bytes!("../examples/props/data.txt");

    assert_eq!(sig.fingerprint(), key.fingerprint());
    assert!(verifies(&sig, &key.to_dalek().unwrap(), data));
}

#[test]
fn rejects_a_wrong_checksum() {
    let armored = signed().1.to_string();
    let start = armored.find("\n=").unwrap() + 2;
    for bad in ["AAAA", "", "AAAAAAAAAAAA"] {
        let mut broken = armored.clone();
        broken.replace_range(start..start + 4, bad);
        assert!(PgpSig::from_ascii_armor(&broken).is_err());
    }
}
