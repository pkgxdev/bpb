//! Pins the OpenPGP bytes bpb emits, for a fixed throwaway key and time.

use ed25519_dalek::SigningKey;
use pbp::{KeyFlags, PgpKey, PgpSig, SigType};
use sha2::{Digest, Sha256, Sha512};

const TIME: u32 = 1_700_000_000;
const DATA: &[u8] = b"tree 0000\n\nmessage\n";

const PUBLIC_KEY: &str = r"-----BEGIN PGP PUBLIC KEY BLOCK-----

mQAzBGVT8QAWCSsGAQQB2kcPAQEHQOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIstQAX
VGVzdCA8dGVzdEBleGFtcGxlLmNvbT6JAHsEExYIACMWIQQ0LCX9P+cd+P3KQCuN/F/OQQKM1QUC
ZVPxAAIbAwIXgAAKCRCN/F/OQQKM1WXZAQCbDBGEGBA7wygad5gifh3gbkNr+WeOTGLhPgKWRgp7
YAEAlQuA6uYNuDQJwdYXfnG5T0l5WU2mWuVl4wEmuOfM+wU=
=X9Ap
-----END PGP PUBLIC KEY BLOCK-----
";

const SIGNATURE: &str = r"-----BEGIN PGP SIGNATURE-----

iQB1BAAWCAAdFiEENCwl/T/nHfj9ykArjfxfzkECjNUFAmVT8QAACgkQjfxfzkECjNVgggD/WGrV
KraO5O4UKpkA8+VkL6dYAwRBoSso/dQe89coG9oA/iaCszl31AZfh9PiiTpJakD+oQgEI0YcK622
sg8At7YC
=5jvj
-----END PGP SIGNATURE-----
";

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn public_key() -> PgpKey {
    PgpKey::from_dalek::<Sha256, Sha512>(
        &key(),
        KeyFlags::SIGN | KeyFlags::CERTIFY,
        TIME,
        "Test <test@example.com>",
    )
}

fn signature() -> PgpSig {
    PgpSig::from_dalek::<Sha256, Sha512>(
        &key(),
        DATA,
        public_key().fingerprint(),
        SigType::BinaryDocument,
        TIME,
    )
}

#[test]
fn output_is_unchanged() {
    assert_eq!(public_key().to_string(), PUBLIC_KEY);
    assert_eq!(signature().to_string(), SIGNATURE);
}

#[test]
fn signature_verifies_only_for_its_data() {
    let verifies = |data: &[u8]| {
        signature().verify_dalek::<Sha256, Sha512, _>(&key().verifying_key(), |h| h.input(data))
    };
    assert!(verifies(DATA));
    assert!(!verifies(b"tree 0000\n\nanother message\n"));
}

#[test]
fn parse_errors_read_the_same() {
    let error = PgpSig::from_ascii_armor("not armor").err().unwrap();
    assert_eq!(error.to_string(), "Invalid ASCII armor format");
}
