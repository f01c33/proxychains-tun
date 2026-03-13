use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::Aes128Gcm;
use anyhow::{anyhow, Context, Result};
use md5::Digest;
use rand::Rng;
use tokio::io::AsyncWriteExt;

use super::{BoxStream, Target};

/// Establish a VMess proxy tunnel using the modern AEAD authentication format.
///
/// Delegates to [`connect_aead`]. See its documentation for details.
///
/// # Errors
///
/// Returns an error if UUID parsing, encryption, or stream I/O fails.
pub async fn connect(stream: BoxStream, target: &Target, uuid_str: &str) -> Result<BoxStream> {
    connect_aead(stream, target, uuid_str).await
}

/// Establish a VMess proxy tunnel using AEAD authentication (VMess AEAD format).
///
/// Constructs and sends the VMess AEAD request header — including the encrypted
/// auth ID, encrypted header length, and encrypted request header — then returns
/// the stream ready for transparent data forwarding.
///
/// # Arguments
///
/// * `stream` — established TCP connection to the VMess server
/// * `target` — ultimate destination the server should proxy to
/// * `uuid_str` — VMess user UUID (standard dashed format or 32-char hex)
///
/// # Errors
///
/// Returns an error if UUID parsing, KDF/encryption, or stream I/O fails.
pub async fn connect_aead(stream: BoxStream, target: &Target, uuid_str: &str) -> Result<BoxStream> {
    let mut stream = stream;
    let uuid_bytes: [u8; 16] = parse_uuid(uuid_str)?;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system time")?
        .as_secs();

    let cmd_key = compute_cmd_key(&uuid_bytes);
    let auth_key_vec = kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
    let auth_key: [u8; 16] = auth_key_vec[..16].try_into().expect("auth key length");

    // Generate all random bytes before any await points so ThreadRng is
    // not held across .await (ThreadRng is !Send).
    let (rand_bytes, nonce): ([u8; 4], [u8; 8]) = {
        let mut rng = rand::thread_rng();
        (rng.gen(), rng.gen())
    };

    let auth_id_plain = build_auth_id_plain(timestamp, &rand_bytes);
    let e_auid = aes_ecb_encrypt_block(&auth_id_plain, &auth_key);

    let header_plain = build_request_header(target)?;
    let header_len = header_plain.len() as u16;

    let length_key_vec = kdf(
        &cmd_key,
        &[b"VMess Header AEAD Key_Length", &e_auid, &nonce],
    );
    let length_nonce_vec = kdf(
        &cmd_key,
        &[b"VMess Header AEAD Nonce_Length", &e_auid, &nonce],
    );
    let encrypted_length = aes_gcm_encrypt(
        &header_len.to_be_bytes(),
        &e_auid,
        &length_key_vec[..16],
        &length_nonce_vec[..12],
    )?;

    let header_key_vec = kdf(&cmd_key, &[b"VMess Header AEAD Key", &e_auid, &nonce]);
    let header_nonce_vec = kdf(&cmd_key, &[b"VMess Header AEAD Nonce", &e_auid, &nonce]);
    let encrypted_header = aes_gcm_encrypt(
        &header_plain,
        &e_auid,
        &header_key_vec[..16],
        &header_nonce_vec[..12],
    )?;

    stream
        .write_all(&e_auid)
        .await
        .context("vmess: send EAuID")?;
    stream
        .write_all(&encrypted_length)
        .await
        .context("vmess: send ALen")?;
    stream
        .write_all(&nonce)
        .await
        .context("vmess: send nonce")?;
    stream
        .write_all(&encrypted_header)
        .await
        .context("vmess: send header")?;
    stream.flush().await.context("vmess: flush")?;

    Ok(stream)
}

/// Establish a VMess proxy tunnel using the legacy MD5 authentication format.
///
/// Sends an HMAC-MD5 auth token followed by an AES-CFB encrypted request header.
/// This is the original VMess authentication scheme, retained for compatibility
/// with older servers that do not support AEAD. Prefer [`connect_aead`] where possible.
///
/// # Arguments
///
/// * `stream` — established TCP connection to the VMess server
/// * `target` — ultimate destination the server should proxy to
/// * `uuid_str` — VMess user UUID (standard dashed format or 32-char hex)
///
/// # Errors
///
/// Returns an error if UUID parsing or stream I/O fails.
#[allow(dead_code)]
pub async fn connect_md5(stream: BoxStream, target: &Target, uuid_str: &str) -> Result<BoxStream> {
    let mut stream = stream;
    let uuid_bytes: [u8; 16] = parse_uuid(uuid_str)?;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system time")?
        .as_secs();

    let auth_token = build_auth_token_md5(&uuid_bytes, timestamp);
    stream
        .write_all(&auth_token)
        .await
        .context("vmess: send auth token")?;

    let header = build_request_header_md5(&uuid_bytes, timestamp, target)?;
    stream
        .write_all(&header)
        .await
        .context("vmess: send header")?;
    stream.flush().await.context("vmess: flush")?;

    Ok(stream)
}

fn parse_uuid(s: &str) -> Result<[u8; 16]> {
    let no_dashes: String = s.chars().filter(|c| *c != '-').collect();
    if no_dashes.len() != 32 {
        return Err(anyhow!("invalid UUID length"));
    }
    let mut bytes = [0u8; 16];
    for i in 0..16 {
        bytes[i] = u8::from_str_radix(&no_dashes[i * 2..i * 2 + 2], 16)
            .with_context(|| format!("invalid hex in UUID at position {}", i * 2))?;
    }
    Ok(bytes)
}

fn compute_cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut hasher = md5::Md5::new();
    hasher.update(uuid);
    hasher.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    let mut key = [0u8; 16];
    key.copy_from_slice(&hasher.finalize());
    key
}

fn kdf(key: &[u8], paths: &[&[u8]]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let mut hmac_creator =
        <HmacSha256 as Mac>::new_from_slice(b"VMess AEAD KDF").expect("HMAC key init");
    for path in paths {
        let prev_result = hmac_creator.clone().finalize();
        let mut inner_hmac =
            <HmacSha256 as Mac>::new_from_slice(&prev_result.into_bytes()).expect("HMAC key init");
        inner_hmac.update(path);
        hmac_creator = inner_hmac;
    }
    let final_result = hmac_creator.finalize();
    let mut key_hmac =
        <HmacSha256 as Mac>::new_from_slice(&final_result.into_bytes()).expect("HMAC key init");
    key_hmac.update(key);
    key_hmac.finalize().into_bytes().to_vec()
}

fn build_auth_id_plain(timestamp: u64, rand_bytes: &[u8; 4]) -> [u8; 16] {
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&timestamp.to_be_bytes());
    plain[8..12].copy_from_slice(rand_bytes);
    let crc = crc32fast::hash(&plain[..12]);
    plain[12..16].copy_from_slice(&crc.to_be_bytes());
    plain
}

fn aes_ecb_encrypt_block(plaintext: &[u8; 16], key: &[u8; 16]) -> [u8; 16] {
    use aes::cipher::generic_array::GenericArray;
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut block = GenericArray::clone_from_slice(plaintext);
    cipher.encrypt_block(&mut block);
    let mut result = [0u8; 16];
    result.copy_from_slice(&block);
    result
}

fn aes_gcm_encrypt(plaintext: &[u8], aad: &[u8], key: &[u8], nonce: &[u8]) -> Result<Vec<u8>> {
    use aes_gcm::aead::generic_array::GenericArray;
    use aes_gcm::aead::{Aead, KeyInit as AeadKeyInit, Payload};

    let cipher = Aes128Gcm::new_from_slice(key).context("invalid AES-GCM key")?;
    let nonce_arr = GenericArray::from_slice(nonce);
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    cipher
        .encrypt(nonce_arr, payload)
        .map_err(|e| anyhow!("AES-GCM encrypt: {}", e))
}

fn build_request_header(target: &Target) -> Result<Vec<u8>> {
    let mut rng = rand::thread_rng();

    let data_iv: [u8; 16] = rng.gen();
    let data_key: [u8; 16] = rng.gen();
    let response_auth: u8 = rng.gen();

    let options: u8 = 0x05;

    let padding_len: u8 = rng.gen_range(0..16);
    let security: u8 = 0x03;

    let reserved: u8 = 0x00;
    let cmd: u8 = 0x01;

    let port = target.port();

    // Fixed prefix: 1+16+16+1+1+1+1+1+2+1 = 41 bytes before the address.
    // Address variable part: 4 (IPv4), 16 (IPv6), or 1+hostname_len (domain).
    // Suffix: up to 15 padding bytes + 4-byte FNV checksum.
    let addr_extra = match target {
        Target::Ip(std::net::IpAddr::V4(_), _) => 4,
        Target::Ip(std::net::IpAddr::V6(_), _) => 16,
        Target::Host(h, _) => 1 + h.len(),
    };
    let mut plaintext = Vec::with_capacity(41 + addr_extra + padding_len as usize + 4);

    plaintext.push(0x01);
    plaintext.extend_from_slice(&data_iv);
    plaintext.extend_from_slice(&data_key);
    plaintext.push(response_auth);
    plaintext.push(options);
    plaintext.push((padding_len << 4) | security);
    plaintext.push(reserved);
    plaintext.push(cmd);
    plaintext.extend_from_slice(&port.to_be_bytes());
    match target {
        Target::Ip(ip, _) => match ip {
            std::net::IpAddr::V4(ipv4) => {
                plaintext.push(0x01);
                plaintext.extend_from_slice(&ipv4.octets());
            }
            std::net::IpAddr::V6(ipv6) => {
                plaintext.push(0x03);
                plaintext.extend_from_slice(&ipv6.octets());
            }
        },
        Target::Host(host, _) => {
            plaintext.push(0x02);
            plaintext.push(host.len() as u8);
            plaintext.extend_from_slice(host.as_bytes());
        }
    }

    for _ in 0..padding_len {
        plaintext.push(rng.gen());
    }

    let checksum = fnv1a_hash(&plaintext);
    plaintext.extend_from_slice(&checksum.to_be_bytes());

    Ok(plaintext)
}

fn build_auth_token_md5(uuid: &[u8; 16], timestamp: u64) -> [u8; 16] {
    use hmac::{Hmac, Mac};
    type HmacMd5 = Hmac<md5::Md5>;

    let ts_bytes = timestamp.to_be_bytes();
    let mut mac = <HmacMd5 as Mac>::new_from_slice(uuid).expect("HMAC can take key of any size");
    mac.update(&ts_bytes);
    let result = mac.finalize();
    let mut token = [0u8; 16];
    token.copy_from_slice(&result.into_bytes());
    token
}

fn build_request_header_md5(uuid: &[u8; 16], timestamp: u64, target: &Target) -> Result<Vec<u8>> {
    let mut key = [0u8; 16];
    {
        let mut hasher = md5::Md5::new();
        hasher.update(uuid);
        hasher.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        key.copy_from_slice(&hasher.finalize());
    }

    let mut iv = [0u8; 16];
    {
        let ts_be = timestamp.to_be_bytes();
        let mut hasher = md5::Md5::new();
        hasher.update(ts_be);
        hasher.update(ts_be);
        hasher.update(ts_be);
        hasher.update(ts_be);
        iv.copy_from_slice(&hasher.finalize());
    }

    let mut rng = rand::thread_rng();
    let data_iv: [u8; 16] = rng.gen();
    let data_key: [u8; 16] = rng.gen();
    let response_auth: u8 = rng.gen();
    let options: u8 = 0x01;
    let padding_len: u8 = rng.gen_range(0..16);
    let security: u8 = 0x01;
    let reserved: u8 = 0x00;
    let cmd: u8 = 0x01;

    let port = target.port();

    let addr_extra = match target {
        Target::Ip(std::net::IpAddr::V4(_), _) => 4,
        Target::Ip(std::net::IpAddr::V6(_), _) => 16,
        Target::Host(h, _) => 1 + h.len(),
    };
    let mut plaintext = Vec::with_capacity(41 + addr_extra + padding_len as usize + 4);

    plaintext.push(0x01);
    plaintext.extend_from_slice(&data_iv);
    plaintext.extend_from_slice(&data_key);
    plaintext.push(response_auth);
    plaintext.push(options);
    plaintext.push((padding_len << 4) | security);
    plaintext.push(reserved);
    plaintext.push(cmd);
    plaintext.extend_from_slice(&port.to_be_bytes());
    match target {
        Target::Ip(ip, _) => match ip {
            std::net::IpAddr::V4(ipv4) => {
                plaintext.push(0x01);
                plaintext.extend_from_slice(&ipv4.octets());
            }
            std::net::IpAddr::V6(ipv6) => {
                plaintext.push(0x03);
                plaintext.extend_from_slice(&ipv6.octets());
            }
        },
        Target::Host(host, _) => {
            plaintext.push(0x02);
            plaintext.push(host.len() as u8);
            plaintext.extend_from_slice(host.as_bytes());
        }
    }

    for _ in 0..padding_len {
        plaintext.push(rng.gen());
    }

    let checksum = fnv1a_hash(&plaintext);
    plaintext.extend_from_slice(&checksum.to_be_bytes());

    let encrypted = aes_cfb_encrypt(&plaintext, &key, &iv);
    Ok(encrypted)
}

fn aes_cfb_encrypt(plaintext: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Vec<u8> {
    use aes::cipher::generic_array::GenericArray;
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut ciphertext = Vec::with_capacity(plaintext.len());
    let mut feedback = *iv;

    for chunk in plaintext.chunks(16) {
        let mut keystream = GenericArray::clone_from_slice(&feedback);
        cipher.encrypt_block(&mut keystream);
        let chunk_start = ciphertext.len();

        for (i, &byte) in chunk.iter().enumerate() {
            ciphertext.push(byte ^ keystream[i]);
        }

        if chunk.len() == 16 {
            feedback.copy_from_slice(&ciphertext[chunk_start..chunk_start + 16]);
        }
    }
    ciphertext
}

fn fnv1a_hash(data: &[u8]) -> u32 {
    let mut hash: u32 = 2166136261;
    for &byte in data {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(16777619);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_uuid() {
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let bytes = parse_uuid(uuid).unwrap();
        assert_eq!(
            bytes,
            [
                0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3,
                0x08, 0x11,
            ]
        );
    }

    #[test]
    fn test_compute_cmd_key() {
        let uuid = [
            0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3,
            0x08, 0x11,
        ];
        let key = compute_cmd_key(&uuid);
        assert_eq!(key.len(), 16);
    }

    #[test]
    fn test_build_auth_id_plain() {
        let ts: u64 = 1_700_000_000;
        let rand_bytes = [0x01, 0x02, 0x03, 0x04];
        let plain = build_auth_id_plain(ts, &rand_bytes);
        assert_eq!(plain.len(), 16);
        assert_eq!(&plain[..8], &ts.to_be_bytes());
        assert_eq!(&plain[8..12], &rand_bytes);

        let expected_crc = crc32fast::hash(&plain[..12]);
        assert_eq!(
            u32::from_be_bytes(plain[12..16].try_into().unwrap()),
            expected_crc
        );
    }

    #[test]
    fn test_aes_ecb_encrypt_block() {
        let key = [0u8; 16];
        let plaintext = [0u8; 16];
        let ciphertext = aes_ecb_encrypt_block(&plaintext, &key);
        assert_eq!(ciphertext.len(), 16);
    }

    #[test]
    fn test_fnv1a_hash() {
        assert_eq!(fnv1a_hash(b""), 2166136261);
        assert_eq!(fnv1a_hash(b"a"), 0xe40c292c);
    }

    #[test]
    fn test_kdf_produces_32_bytes() {
        let key = [0u8; 16];
        let result = kdf(&key, &[b"test path"]);
        assert_eq!(result.len(), 32);
    }

    #[test]
    fn test_kdf_two_paths_differ_from_one() {
        let key = [0u8; 16];
        let one_path = kdf(&key, &[b"path1"]);
        let two_paths = kdf(&key, &[b"path1", b"path2"]);
        assert_ne!(one_path, two_paths, "chaining paths must change output");
    }

    #[test]
    fn test_kdf_different_keys_differ() {
        let a = kdf(b"key_a", &[b"path"]);
        let b = kdf(b"key_b", &[b"path"]);
        assert_ne!(a, b);
    }

    #[test]
    fn test_parse_uuid_invalid_hex_errors() {
        assert!(parse_uuid("not-a-uuid-hex-string-bad-chars!!").is_err());
    }

    #[test]
    fn test_parse_uuid_wrong_length_errors() {
        assert!(parse_uuid("tooshort").is_err());
    }

    #[test]
    fn test_build_auth_id_first_8_bytes_are_timestamp() {
        let ts: u64 = 1_700_000_000;
        let rand_bytes = [0xDE, 0xAD, 0xBE, 0xEF];
        let plain = build_auth_id_plain(ts, &rand_bytes);
        assert_eq!(&plain[..8], &ts.to_be_bytes());
        assert_eq!(&plain[8..12], &rand_bytes);
    }

    #[test]
    fn test_build_auth_id_crc_covers_first_12_bytes() {
        let plain = build_auth_id_plain(0, &[0; 4]);
        let expected_crc = crc32fast::hash(&plain[..12]);
        assert_eq!(
            u32::from_be_bytes(plain[12..16].try_into().unwrap()),
            expected_crc
        );
    }

    #[test]
    fn test_fnv1a_empty_is_offset_basis() {
        // FNV-1a offset basis for 32-bit is 2166136261.
        assert_eq!(fnv1a_hash(b""), 2166136261);
    }

    #[test]
    fn test_aes_ecb_different_keys_differ() {
        let block = [1u8; 16];
        let key_a = [0u8; 16];
        let key_b = [0xFF; 16];
        assert_ne!(
            aes_ecb_encrypt_block(&block, &key_a),
            aes_ecb_encrypt_block(&block, &key_b)
        );
    }
}
