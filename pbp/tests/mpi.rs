//! RFC 4880 MPIs carry no leading zero bytes, so R and S are not always 32 bytes.
#![cfg(feature = "dalek")]

use ed25519_dalek::{Signer, SigningKey};
use pbp::{KeyFlags, PgpKey, PgpSig, SigType};
use sha2::{Digest, Sha256, Sha512};

/// The MPIs follow the header, the subpackets and the two hash bytes.
const MPIS: usize = 3 + 4 + 2 + 29 + 2 + 10 + 2;

/// A half with `zeros` leading zero bytes, the rest 0xab.
fn half(zeros: usize) -> [u8; 32] {
    let mut half = [0xab; 32];
    half[..zeros].fill(0);
    half
}

/// The MPI that half must be written as: its bit count, then the bytes left.
fn mpi(zeros: usize) -> Vec<u8> {
    let bytes = vec![0xab; 32 - zeros];
    let mut mpi = ((bytes.len() * 8) as u16).to_be_bytes().to_vec();
    mpi.extend(bytes);
    mpi
}

fn crafted(r: [u8; 32], s: [u8; 32]) -> PgpSig {
    PgpSig::new::<Sha256, _>(b"data", [1; 20], SigType::BinaryDocument, 0, &[], |_| {
        let mut signature = [0; 64];
        signature[..32].copy_from_slice(&r);
        signature[32..].copy_from_slice(&s);
        signature
    })
}

#[test]
fn leading_zero_bytes_are_stripped_and_restored() {
    for zeros in [0, 1, 2, 32] {
        for (r, s) in [(zeros, 0), (0, zeros), (zeros, zeros)] {
            let sig = crafted(half(r), half(s));
            assert_eq!(sig.as_bytes()[MPIS..], [mpi(r), mpi(s)].concat()[..]);

            let parsed = PgpSig::from_bytes(sig.as_bytes()).unwrap();
            assert_eq!(parsed.signature()[..32], half(r));
            assert_eq!(parsed.signature()[32..], half(s));
        }
    }
}

/// A real signature whose R or S starts with a zero byte still verifies.
#[test]
fn short_signature_verifies_after_armor() {
    let secret = SigningKey::from_bytes(&[3; 32]);
    let key = PgpKey::from_dalek::<Sha256, Sha512>(&secret, KeyFlags::SIGN, 1_700_000_000, "t");
    let data = b"message 19\n";
    let sig = PgpSig::from_dalek::<Sha256, Sha512>(
        &secret,
        data,
        key.fingerprint(),
        SigType::BinaryDocument,
        1_700_000_000,
    );
    assert!(sig.signature()[0] == 0 || sig.signature()[32] == 0);
    assert!(sig.as_bytes().len() < MPIS + 68);

    let parsed = PgpSig::from_ascii_armor(&sig.to_string()).unwrap();
    assert_eq!(parsed.signature(), sig.signature());
    assert!(parsed.verify_dalek::<Sha256, Sha512, _>(&secret.verifying_key(), |h| h.input(data)));
    // the padding restores exactly what dalek produced
    let mut hash = Sha256::default();
    hash.input(data);
    hash.input(parsed.hashed_section());
    hash.input(&[0x04, 0xff]);
    hash.input(&(parsed.hashed_section().len() as u32).to_be_bytes());
    assert_eq!(parsed.signature(), secret.sign(&hash.result()).to_bytes());
}

#[test]
fn malformed_mpis_are_rejected() {
    let good = crafted(half(0), half(0)).as_bytes().to_vec();
    let with_length = |mut bytes: Vec<u8>| {
        let len = ((bytes.len() - 3) as u16).to_be_bytes();
        bytes[1..3].copy_from_slice(&len);
        bytes
    };

    let mut oversized = good.clone();
    oversized[MPIS..MPIS + 2].copy_from_slice(&257u16.to_be_bytes());

    let mut truncated = good.clone();
    truncated.pop();

    let mut trailing = good.clone();
    trailing.push(0);

    assert!(PgpSig::from_bytes(&good).is_ok());
    for bad in [oversized, with_length(truncated), with_length(trailing)] {
        assert!(PgpSig::from_bytes(&bad).is_err());
    }
}
