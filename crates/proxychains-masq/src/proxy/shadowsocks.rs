use aes_gcm::aead::Aead;
use chacha20poly1305::{aead::KeyInit, ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use md5::{Digest as Md5Digest, Md5};
use sha1::Sha1;

#[derive(Clone, Copy, Debug)]
pub enum Cipher {
    Chacha20Poly1305,
    Aes128Gcm,
    Aes256Gcm,
}

impl Cipher {
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_lowercase().as_str() {
            "chacha20-ietf-poly1305" | "chacha20poly1305" => Some(Cipher::Chacha20Poly1305),
            "aes-128-gcm" | "aes128gcm" => Some(Cipher::Aes128Gcm),
            "aes-256-gcm" | "aes256gcm" => Some(Cipher::Aes256Gcm),
            _ => None,
        }
    }

    pub fn key_len(&self) -> usize {
        match self {
            Cipher::Chacha20Poly1305 => 32,
            Cipher::Aes128Gcm => 16,
            Cipher::Aes256Gcm => 32,
        }
    }

    pub fn nonce_len(&self) -> usize {
        12
    }
}

pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len);
    let mut previous = Vec::new();

    while key.len() < key_len {
        let mut hasher = Md5::new();
        hasher.update(&previous);
        hasher.update(password);
        let result = hasher.finalize();
        let arr: [u8; 16] = result.into();
        key.extend_from_slice(&arr);
        previous = arr.to_vec();
    }

    key.truncate(key_len);
    key
}

pub fn hkdf_derive(master_key: &[u8], salt: &[u8], output_len: usize) -> Vec<u8> {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut okm = vec![0u8; output_len];
    hk.expand(b"shadowsocks", &mut okm).expect("hkdf expand");
    okm
}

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

pub fn encode_target_address(target: &super::Target) -> Vec<u8> {
    let mut addr = Vec::new();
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

pub fn create_aead_chunk(
    cipher: Cipher,
    subkey: &[u8],
    nonce: u16,
    data: &[u8],
) -> Result<Vec<u8>, String> {
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[10..].copy_from_slice(&nonce.to_le_bytes());

    let mut ciphertext = aead_encrypt(cipher, subkey, &nonce_bytes, data)?;

    let mut chunk = Vec::new();
    let len = (ciphertext.len() as u16).to_be_bytes();
    chunk.extend_from_slice(&len);
    chunk.append(&mut ciphertext);

    Ok(chunk)
}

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

use anyhow::{anyhow, Context, Result};
use rand::RngCore;
use tokio::io::AsyncWriteExt;

use super::{BoxStream, Target};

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

    let mut header = Vec::new();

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
}
