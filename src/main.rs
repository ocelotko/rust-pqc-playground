use pqcrypto::sign::mldsa65::*;
use pqcrypto::traits::sign::{PublicKey as _, SecretKey as _, SignedMessage as _};

// Helper function to format long hex strings into readable chunks
fn chunk_hex(hex_string: &str, chunk_size: usize) -> String {
    hex_string
        .as_bytes()
        .chunks(chunk_size)
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect::<Vec<String>>()
        .join(" ")
}

fn main() {
    let message: &[u8] = b"The quick brown fox jumps over the lazy dog.";

    let (pk, sk) = keypair();
    let pk_hex = hex::encode(pk.as_bytes());
    let sk_hex = hex::encode(sk.as_bytes());

    const PK_SIZE: usize = public_key_bytes();
    const SK_SIZE: usize = secret_key_bytes();

    // Slice size: 64 bytes = 128 hex chars
    const KEY_SLICE_SIZE: usize = 128;
    // Hex chunk size for printing
    const HEX_CHUNK_SIZE: usize = 32;

    // --- KEY AND SIZE DISPLAY ---
    println!("\n## ML-DSA-65 Test Setup");
    println!("---------------------------------");
    println!("Message: \"{}\"", String::from_utf8_lossy(message));
    println!("Public Key Length:   {} bytes", PK_SIZE);
    println!("Private Key Length:  {} bytes", SK_SIZE);

    // --- KEY MATERIAL DISPLAY ---
    println!("\n## Key Material Samples ({} bytes)", KEY_SLICE_SIZE / 2);
    println!("---------------------------------");

    // PUBLIC KEY
    println!("Public Key (Start):");
    println!("  {}", chunk_hex(&pk_hex[..KEY_SLICE_SIZE], HEX_CHUNK_SIZE));

    // PRIVATE KEY (START)
    println!("\nPrivate Key (Start):");
    println!("  {}", chunk_hex(&sk_hex[..KEY_SLICE_SIZE], HEX_CHUNK_SIZE));

    // PRIVATE KEY (MIDDLE)
    let sk_mid_start = (SK_SIZE * 2) / 2;
    let sk_mid_end = sk_mid_start + KEY_SLICE_SIZE;
    println!("\nPrivate Key (Middle):");
    println!(
        "  {}",
        chunk_hex(&sk_hex[sk_mid_start..sk_mid_end], HEX_CHUNK_SIZE)
    );
    println!("---------------------------------");

    // --- SIGNATURE AND VERIFICATION ---
    let signature = sign(message, &sk);
    let signature_hex = hex::encode(signature.as_bytes());

    // Slice size: 128 bytes = 256 hex chars
    const SIG_SLICE_SIZE: usize = 256;
    let sig_end_index = signature_hex.len().min(SIG_SLICE_SIZE);

    println!("\n## Signature Sample ({} bytes)", SIG_SLICE_SIZE / 2);
    println!("---------------------------------");
    println!("Signature (Start):");
    println!(
        "  {}",
        chunk_hex(&signature_hex[..sig_end_index], HEX_CHUNK_SIZE)
    );
    println!("---------------------------------");

    println!("\n## Verification Result");
    println!("---------------------------------");
    match open(&signature, &pk) {
        Ok(verified_message) => {
            assert!(verified_message == message);

            let verified_hex = hex::encode(&verified_message);

            // VERIFIED MESSAGE (CHUNKED)
            println!("Verification Status:   SUCCESS");
            println!("Verified Message (Hex):");
            println!("  {}", chunk_hex(&verified_hex, HEX_CHUNK_SIZE));
        }
        Err(e) => {
            panic!("Verification failed: {:?}", e);
        }
    }
    println!("---------------------------------");
}
