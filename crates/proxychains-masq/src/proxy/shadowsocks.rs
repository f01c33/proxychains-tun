use aes_gcm::aead::Aead;
use anyhow::{anyhow, Context, Result};
use chacha20poly1305::{aead::KeyInit, ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use md5::{Digest as Md5Digest, Md5};
use rand::RngCore;
use sha1::Sha1;
use tokio::io::AsyncWriteExt;

use super::{BoxStream, Target};

/// Supported AEAD cipher suites for Shadowsocks.
#[derive(Clone, Copy, Debug)]
pub enum Cipher {
    Chacha20Poly1305,
    Aes128Gcm,
    Aes256Gcm,
}

impl Cipher {
    /// Resolve a cipher from its canonical name string.
    ///
    /// Accepts both OpenSSL-style (`chacha20-ietf-poly1305`) and compact
    /// (`chacha20poly1305`) name variants.
    ///
    /// Returns `None` if the name is not recognised.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_lowercase().as_str() {
            "chacha20-ietf-poly1305" | "chacha20poly1305" => Some(Cipher::Chacha20Poly1305),
            "aes-128-gcm" | "aes128gcm" => Some(Cipher::Aes128Gcm),
            "aes-256-gcm" | "aes256gcm" => Some(Cipher::Aes256Gcm),
            _ => None,
        }
    }

    /// Return the required key length in bytes for this cipher.
    pub fn key_len(&self) -> usize {
        match self {
            Cipher::Chacha20Poly1305 => 32,
            Cipher::Aes128Gcm => 16,
            Cipher::Aes256Gcm => 32,
        }
    }

    /// Return the nonce length in bytes (always 12 for AEAD ciphers used here).
    pub fn nonce_len(&self) -> usize {
        12
    }
}

/// Derive a symmetric key from a password using OpenSSL's EVP_BytesToKey (MD5 chaining).
///
/// This replicates the legacy key derivation used by classic Shadowsocks
/// implementations before AEAD streams introduced proper salted KDF.
///
/// # Arguments
///
/// * `password` — raw password bytes
/// * `key_len` — desired output key length in bytes
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len);
    // Stack-allocated buffer; `prev_len` is 0 on the first iteration (empty
    // previous hash) and 16 thereafter, matching OpenSSL EVP_BytesToKey semantics.
    let mut previous = [0u8; 16];
    let mut prev_len = 0usize;

    while key.len() < key_len {
        let mut hasher = Md5::new();
        hasher.update(&previous[..prev_len]);
        hasher.update(password);
        let arr: [u8; 16] = hasher.finalize().into();
        key.extend_from_slice(&arr);
        previous = arr;
        prev_len = 16;
    }

    key.truncate(key_len);
    key
}

/// Derive a per-session subkey from the master key and a random salt using HKDF-SHA1.
///
/// This is the subkey derivation step defined in the Shadowsocks AEAD spec.
///
/// # Arguments
///
/// * `master_key` — key derived from the password via [`evp_bytes_to_key`]
/// * `salt` — random per-session salt sent in the stream header
/// * `output_len` — desired subkey length (must match the cipher's key length)
pub fn hkdf_derive(master_key: &[u8], salt: &[u8], output_len: usize) -> Vec<u8> {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut okm = vec![0u8; output_len];
    hk.expand(b"shadowsocks", &mut okm).expect("hkdf expand");
    okm
}

/// Encrypt `plaintext` with the given AEAD cipher, key, and nonce.
///
/// # Returns
///
/// The authenticated ciphertext (plaintext + authentication tag).
///
/// # Errors
///
/// Returns a descriptive `String` error if the key or encryption operation fails.
pub fn aead_encrypt(
    cipher: Cipher,
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    match cipher {
        Cipher::Chacha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| format!("ChaCha20Poly1305 key error: {}", e))?;
            let nonce = Nonce::from_slice(nonce);
            let ciphertext = cipher
                .encrypt(nonce, plaintext)
                .map_err(|e| format!("encryption error: {}", e))?;
            Ok(ciphertext)
        }
        Cipher::Aes128Gcm => {
            let cipher = aes_gcm::Aes128Gcm::new_from_slice(key)
                .map_err(|e| format!("AesGcm key error: {}", e))?;
            let nonce = aes_gcm::Nonce::from_slice(nonce);
            let ciphertext = cipher
                .encrypt(nonce, plaintext)
                .map_err(|e| format!("encryption error: {}", e))?;
            Ok(ciphertext)
        }
        Cipher::Aes256Gcm => {
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(key)
                .map_err(|e| format!("AesGcm key error: {}", e))?;
            let nonce = aes_gcm::Nonce::from_slice(nonce);
            let ciphertext = cipher
                .encrypt(nonce, plaintext)
                .map_err(|e| format!("encryption error: {}", e))?;
            Ok(ciphertext)
        }
    }
}

/// Decrypt `ciphertext` with the given AEAD cipher, key, and nonce.
///
/// # Returns
///
/// The authenticated plaintext.
///
/// # Errors
///
/// Returns a descriptive `String` error if the key, authentication tag check, or
/// decryption operation fails.
pub fn aead_decrypt(
    cipher: Cipher,
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    match cipher {
        Cipher::Chacha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| format!("ChaCha20Poly1305 key error: {}", e))?;
            let nonce = Nonce::from_slice(nonce);
            let plaintext = cipher
                .decrypt(nonce, ciphertext)
                .map_err(|e| format!("decryption error: {}", e))?;
            Ok(plaintext)
        }
        Cipher::Aes128Gcm => {
            let cipher = aes_gcm::Aes128Gcm::new_from_slice(key)
                .map_err(|e| format!("AesGcm key error: {}", e))?;
            let nonce = aes_gcm::Nonce::from_slice(nonce);
            let plaintext = cipher
                .decrypt(nonce, ciphertext)
                .map_err(|e| format!("decryption error: {}", e))?;
            Ok(plaintext)
        }
        Cipher::Aes256Gcm => {
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(key)
                .map_err(|e| format!("AesGcm key error: {}", e))?;
            let nonce = aes_gcm::Nonce::from_slice(nonce);
            let plaintext = cipher
                .decrypt(nonce, ciphertext)
                .map_err(|e| format!("decryption error: {}", e))?;
            Ok(plaintext)
        }
    }
}

/// Encode a proxy target address into the Shadowsocks ATYP wire format.
///
/// Layout:
/// - IPv4 — `0x01` + 4 bytes + 2-byte BE port
/// - IPv6 — `0x04` + 16 bytes + 2-byte BE port
/// - Domain — `0x03` + 1-byte length + domain bytes + 2-byte BE port
pub fn encode_target_address(target: &super::Target) -> Vec<u8> {
    // Compute exact capacity up front to avoid reallocations:
    // IPv4 = 1 (atyp) + 4 + 2 (port) = 7
    // IPv6 = 1 + 16 + 2 = 19
    // Domain = 1 + 1 (len) + domain_bytes + 2 = 4 + domain_bytes
    let cap = match target {
        super::Target::Ip(std::net::IpAddr::V4(_), _) => 7,
        super::Target::Ip(std::net::IpAddr::V6(_), _) => 19,
        super::Target::Host(h, _) => 4 + h.len(),
    };
    let mut addr = Vec::with_capacity(cap);
    match target {
        super::Target::Ip(ip, port) => {
            match ip {
                std::net::IpAddr::V4(ipv4) => {
                    addr.push(0x01);
                    addr.extend_from_slice(&ipv4.octets());
                }
                std::net::IpAddr::V6(ipv6) => {
                    addr.push(0x04);
                    addr.extend_from_slice(&ipv6.octets());
                }
            }
            addr.extend_from_slice(&port.to_be_bytes());
        }
        super::Target::Host(host, port) => {
            addr.push(0x03);
            addr.push(host.len() as u8);
            addr.extend_from_slice(host.as_bytes());
            addr.extend_from_slice(&port.to_be_bytes());
        }
    }
    addr
}

/// Encrypt `data` as a Shadowsocks AEAD chunk: `[2-byte BE length] [ciphertext+tag]`.
///
/// Both the length field and the data are encrypted separately; the length ciphertext
/// is prepended so the receiver can determine the data ciphertext size before reading.
///
/// # Arguments
///
/// * `cipher` — AEAD cipher to use
/// * `subkey` — per-session subkey derived from the master key and salt
/// * `nonce` — 16-bit monotonically incrementing counter (LE-encoded into bytes 10..12)
/// * `data` — plaintext payload
///
/// # Errors
///
/// Returns a `String` error if AEAD encryption fails.
pub fn create_aead_chunk(
    cipher: Cipher,
    subkey: &[u8],
    nonce: u16,
    data: &[u8],
) -> Result<Vec<u8>, String> {
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[10..].copy_from_slice(&nonce.to_le_bytes());

    let ciphertext = aead_encrypt(cipher, subkey, &nonce_bytes, data)?;

    // 2 bytes (BE length) + ciphertext + 16-byte auth tag (already in ciphertext).
    let mut chunk = Vec::with_capacity(2 + ciphertext.len());
    chunk.extend_from_slice(&(ciphertext.len() as u16).to_be_bytes());
    chunk.extend_from_slice(&ciphertext);

    Ok(chunk)
}

/// Decrypt a Shadowsocks AEAD chunk from `chunk` bytes.
///
/// Expects the wire format: `[2-byte BE length] [ciphertext+tag]`.
///
/// # Arguments
///
/// * `cipher` — AEAD cipher to use
/// * `subkey` — per-session subkey
/// * `nonce` — 16-bit counter matching the one used during [`create_aead_chunk`]
/// * `chunk` — raw chunk bytes starting with the 2-byte length field
///
/// # Errors
///
/// Returns a `String` error if the chunk is too short, incomplete, or decryption fails.
pub fn decrypt_aead_chunk(
    cipher: Cipher,
    subkey: &[u8],
    nonce: u16,
    chunk: &[u8],
) -> Result<Vec<u8>, String> {
    if chunk.len() < 2 {
        return Err("chunk too short".to_string());
    }

    let len = u16::from_be_bytes([chunk[0], chunk[1]]) as usize;
    if chunk.len() < 2 + len {
        return Err("incomplete chunk".to_string());
    }

    let ciphertext = &chunk[2..2 + len];

    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[10..].copy_from_slice(&nonce.to_le_bytes());

    aead_decrypt(cipher, subkey, &nonce_bytes, ciphertext)
}

/// Establish a Shadowsocks AEAD proxy tunnel over an existing stream.
///
/// Generates a random salt, derives the per-session subkey, encrypts and sends the
/// target address header, then returns the stream ready for transparent forwarding.
///
/// # Arguments
///
/// * `stream` — established TCP connection to the Shadowsocks server
/// * `target` — ultimate destination the server should proxy to
/// * `cipher_name` — AEAD cipher name (e.g. `"chacha20-ietf-poly1305"`)
/// * `password` — Shadowsocks password used for key derivation
///
/// # Errors
///
/// Returns an error if the cipher name is unsupported, encryption fails, or stream
/// I/O fails.
pub async fn connect(
    mut stream: BoxStream,
    target: &Target,
    cipher_name: &str,
    password: &str,
) -> Result<BoxStream> {
    let cipher = Cipher::from_name(cipher_name)
        .ok_or_else(|| anyhow!("unsupported cipher: {}", cipher_name))?;

    let key_len = cipher.key_len();
    let master_key = evp_bytes_to_key(password.as_bytes(), key_len);

    let mut salt = vec![0u8; key_len];
    rand::thread_rng().fill_bytes(&mut salt);

    stream
        .write_all(&salt)
        .await
        .context("shadowsocks: send salt")?;

    let subkey = hkdf_derive(&master_key, &salt, key_len);

    let addr_data = encode_target_address(target);

    // Encrypted length field: 2 plaintext bytes + 16-byte tag.
    // Encrypted address: addr_data.len() plaintext bytes + 16-byte tag.
    let mut header = Vec::with_capacity(18 + addr_data.len() + 16);

    {
        let len_bytes = (addr_data.len() as u16).to_be_bytes();
        let nonce = [0u8; 12];
        let encrypted_len = aead_encrypt(cipher, &subkey, &nonce, &len_bytes)
            .map_err(|e| anyhow::anyhow!("shadowsocks: encrypt length: {}", e))?;
        header.extend_from_slice(&encrypted_len);
    }

    {
        let mut nonce = [0u8; 12];
        nonce[11] = 1;
        let ciphertext = aead_encrypt(cipher, &subkey, &nonce, &addr_data)
            .map_err(|e| anyhow::anyhow!("shadowsocks: encrypt address: {}", e))?;
        header.extend_from_slice(&ciphertext);
    }

    stream
        .write_all(&header)
        .await
        .context("shadowsocks: send address header")?;

    stream.flush().await.context("shadowsocks: flush")?;

    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chacha20_poly1305_roundtrip() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"hello shadowsocks";
        let ciphertext = aead_encrypt(Cipher::Chacha20Poly1305, &key, &nonce, plaintext).unwrap();
        let recovered = aead_decrypt(Cipher::Chacha20Poly1305, &key, &nonce, &ciphertext).unwrap();
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn test_aes_128_gcm_roundtrip() {
        let key = [0u8; 16];
        let nonce = [0u8; 12];
        let plaintext = b"hello aes-gcm";
        let ct = aead_encrypt(Cipher::Aes128Gcm, &key, &nonce, plaintext).unwrap();
        assert_eq!(
            aead_decrypt(Cipher::Aes128Gcm, &key, &nonce, &ct).unwrap(),
            plaintext
        );
    }

    #[test]
    fn test_evp_bytes_to_key_known_vector() {
        let key = evp_bytes_to_key(b"password", 32);
        assert_eq!(key.len(), 32);
        let mut hasher = md5::Md5::new();
        hasher.update(b"password");
        let md5_pw: [u8; 16] = hasher.finalize().into();
        assert_eq!(&key[..16], &md5_pw);
    }

    #[test]
    fn test_hkdf_subkey_derivation() {
        let master = [0u8; 32];
        let salt = [1u8; 32];
        let subkey = hkdf_derive(&master, &salt, 32);
        assert_eq!(subkey.len(), 32);
        assert_eq!(subkey, hkdf_derive(&master, &salt, 32));
    }

    #[test]
    fn test_aes_256_gcm_roundtrip() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"hello aes-256-gcm";
        let ct = aead_encrypt(Cipher::Aes256Gcm, &key, &nonce, plaintext).unwrap();
        assert_eq!(
            aead_decrypt(Cipher::Aes256Gcm, &key, &nonce, &ct).unwrap(),
            plaintext
        );
    }

    #[test]
    fn test_create_decrypt_chunk_roundtrip() {
        let key = [0u8; 32];
        let data = b"chunk payload data";
        let chunk = create_aead_chunk(Cipher::Chacha20Poly1305, &key, 7, data).unwrap();
        let recovered = decrypt_aead_chunk(Cipher::Chacha20Poly1305, &key, 7, &chunk).unwrap();
        assert_eq!(recovered, data);
    }

    #[test]
    fn test_create_decrypt_chunk_nonce_mismatch_fails() {
        let key = [0u8; 32];
        let data = b"payload";
        let chunk = create_aead_chunk(Cipher::Chacha20Poly1305, &key, 0, data).unwrap();
        // Wrong nonce counter (1 vs 0) causes AEAD authentication to fail.
        let result = decrypt_aead_chunk(Cipher::Chacha20Poly1305, &key, 1, &chunk);
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_chunk_too_short_errors() {
        let key = [0u8; 32];
        let result = decrypt_aead_chunk(Cipher::Chacha20Poly1305, &key, 0, &[]);
        assert!(result.is_err());
    }

    #[test]
    fn test_encode_target_address_ipv4() {
        use super::super::Target;
        use std::net::{IpAddr, Ipv4Addr};
        let target = Target::Ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 80);
        let enc = encode_target_address(&target);
        assert_eq!(enc[0], 0x01);
        assert_eq!(&enc[1..5], &[1, 2, 3, 4]);
        assert_eq!(u16::from_be_bytes([enc[5], enc[6]]), 80);
    }

    #[test]
    fn test_encode_target_address_ipv6() {
        use super::super::Target;
        use std::net::{IpAddr, Ipv6Addr};
        let target = Target::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);
        let enc = encode_target_address(&target);
        assert_eq!(enc[0], 0x04);
        assert_eq!(enc.len(), 19); // 1 + 16 + 2
        assert_eq!(u16::from_be_bytes([enc[17], enc[18]]), 443);
    }

    #[test]
    fn test_encode_target_address_hostname() {
        use super::super::Target;
        let target = Target::Host("example.com".to_owned(), 443);
        let enc = encode_target_address(&target);
        assert_eq!(enc[0], 0x03);
        assert_eq!(enc[1], 11); // len("example.com")
        assert_eq!(&enc[2..13], b"example.com");
        assert_eq!(u16::from_be_bytes([enc[13], enc[14]]), 443);
    }

    #[test]
    fn test_cipher_from_name_unknown_returns_none() {
        assert!(Cipher::from_name("rc4-md5").is_none());
        assert!(Cipher::from_name("").is_none());
        assert!(Cipher::from_name("salsa20").is_none());
    }

    #[test]
    fn test_nonce_len_is_always_12() {
        assert_eq!(Cipher::Chacha20Poly1305.nonce_len(), 12);
        assert_eq!(Cipher::Aes128Gcm.nonce_len(), 12);
        assert_eq!(Cipher::Aes256Gcm.nonce_len(), 12);
    }

    #[test]
    fn test_key_len_matches_cipher() {
        assert_eq!(Cipher::Chacha20Poly1305.key_len(), 32);
        assert_eq!(Cipher::Aes128Gcm.key_len(), 16);
        assert_eq!(Cipher::Aes256Gcm.key_len(), 32);
    }
}
