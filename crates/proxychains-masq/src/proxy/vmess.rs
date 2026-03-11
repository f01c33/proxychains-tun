use anyhow::{anyhow, Context, Result};
use tokio::io::AsyncWriteExt;

use super::{BoxStream, Target};
use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use aes::Aes128;
use md5::{Digest, Md5};
use rand::Rng;
pub async fn connect(stream: BoxStream, target: &Target, uuid_str: &str) -> Result<BoxStream> {
    let mut stream = stream;
    let uuid_bytes: [u8; 16] = parse_uuid(uuid_str)?;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system time")?
        .as_secs();
    let auth_token = build_auth_token(&uuid_bytes, timestamp);
    stream
        .write_all(&auth_token)
        .await
        .context("vmess: send auth token")?;
    let header = build_request_header(&uuid_bytes, timestamp, target)?;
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
fn build_auth_token(uuid: &[u8; 16], timestamp: u64) -> [u8; 16] {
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
fn build_request_header(uuid: &[u8; 16], timestamp: u64, target: &Target) -> Result<Vec<u8>> {
    let mut key = [0u8; 16];
    {
        let mut hasher = Md5::new();
        hasher.update(uuid);
        hasher.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        key.copy_from_slice(&hasher.finalize());
    }
    let mut iv = [0u8; 16];
    {
        let ts_be = timestamp.to_be_bytes();
        let mut hasher = Md5::new();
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
    let (addr_type, addr_bytes): (u8, Vec<u8>) = match target {
        Target::Ip(ip, _) => match ip {
            std::net::IpAddr::V4(ipv4) => (0x01, ipv4.octets().to_vec()),
            std::net::IpAddr::V6(ipv6) => (0x03, ipv6.octets().to_vec()),
        },
        Target::Host(host, _) => {
            let mut bytes = vec![host.len() as u8];
            bytes.extend_from_slice(host.as_bytes());
            (0x02, bytes)
        }
    };
    let mut plaintext = vec![0x01];
    plaintext.extend_from_slice(&data_iv);
    plaintext.extend_from_slice(&data_key);
    plaintext.push(response_auth);
    plaintext.push(options);
    plaintext.push((padding_len << 4) | security);
    plaintext.push(reserved);
    plaintext.push(cmd);
    plaintext.extend_from_slice(&port.to_be_bytes());
    plaintext.push(addr_type);
    plaintext.extend_from_slice(&addr_bytes);
    for _ in 0..padding_len {
        plaintext.push(rng.gen());
    }
    let checksum = fnv1a_hash(&plaintext);
    plaintext.extend_from_slice(&checksum.to_be_bytes());
    let encrypted = aes_cfb_encrypt(&plaintext, &key, &iv);
    Ok(encrypted)
}
fn aes_cfb_encrypt(plaintext: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Vec<u8> {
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
    fn test_build_auth_token_deterministic() {
        let uuid = [
            0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3,
            0x08, 0x11,
        ];
        let ts: u64 = 1_700_000_000;
        let token1 = build_auth_token(&uuid, ts);
        let token2 = build_auth_token(&uuid, ts);
        assert_eq!(token1, token2);
        assert_eq!(token1.len(), 16);
    }
    #[test]
    fn test_fnv1a_hash() {
        assert_eq!(fnv1a_hash(b""), 2166136261);
        assert_eq!(fnv1a_hash(b"a"), 0xe40c292c);
    }
}
