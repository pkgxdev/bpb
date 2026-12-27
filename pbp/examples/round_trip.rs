extern crate ed25519_dalek as dalek;
extern crate pbp;
extern crate rand;
extern crate sha2;

use dalek::SigningKey;
use pbp::{KeyFlags, PgpKey, PgpSig, SigType};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256, Sha512};

const DATA: &[u8] = b"How will I ever get out of this labyrinth?";

fn main() {
    let mut cspring = [0u8; 32];
    OsRng.fill_bytes(&mut cspring);
    let keypair = SigningKey::from_bytes(&cspring);

    let key = PgpKey::from_dalek::<Sha256, Sha512>(&keypair, KeyFlags::SIGN, 0, "withoutboats");
    let sig = PgpSig::from_dalek::<Sha256, Sha512>(
        &keypair,
        DATA,
        key.fingerprint(),
        SigType::BinaryDocument,
        0,
    );
    let public_key = key.to_dalek().unwrap();
    if sig.verify_dalek::<Sha256, Sha512, _>(&public_key, |h| h.input(DATA)) {
        println!("Verified successfully.");
    } else {
        println!("Could not verify.");
    }
}
