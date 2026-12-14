//! Generates a self-signed localhost certificate for manual DoT/DoH checks.
//!
//!     cargo run -p ferrous-core --example gen-cert -- /tmp/ferrous-certs
//!
//! Writes `cert.pem` and `key.pem` into the given directory. Development only:
//! never deploy a self-signed certificate.

use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::args().nth(1).unwrap_or_else(|| ".".to_string());
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir)?;

    let generated = rcgen::generate_simple_self_signed(vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ])?;

    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    std::fs::write(&cert, generated.cert.pem())?;
    std::fs::write(&key, generated.signing_key.serialize_pem())?;
    println!("wrote {} and {}", cert.display(), key.display());
    Ok(())
}
