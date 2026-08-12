use std::{
    io,
    pin::Pin,
    task::{ready, Context, Poll},
};

use aes::cipher::generic_array::{typenum::U16, GenericArray};
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::{aead::AeadInPlace, Aes128Gcm, Nonce as GcmNonce};
use anyhow::{anyhow, Context as _, Result};
use bytes::{Bytes, BytesMut};
use rand::Rng;
use sha3::digest::{ExtendableOutput, XofReader};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::{tls, vless_ws, BoxStream, Target};
use crate::chain::ProxyEntry;

// Maximum plaintext bytes per VMess AEAD data chunk.
const MAX_CHUNK: usize = 8192;

// ─── Length masker (SHAKE-128 XOR) ───────────────────────────────────────────

/// SHAKE-128-based length masker used by the VMess chunked data protocol.
///
/// Each call to [`LengthMasker::mask`] consumes 2 bytes from the SHAKE-128 XOF
/// stream seeded with the data IV and returns the 2-byte mask as a `u16`.
pub struct LengthMasker(Box<dyn XofReader + Send>);

impl LengthMasker {
    /// Create a new masker seeded with `seed` (the data IV or its SHA-256 digest).
    pub fn new(seed: &[u8]) -> Self {
        use sha3::digest::Update;
        let mut shake = sha3::Shake128::default();
        Update::update(&mut shake, seed);
        LengthMasker(Box::new(shake.finalize_xof()))
    }

    /// Return the next 2-byte mask from the XOF stream.
    pub fn mask(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.0.read(&mut b);
        u16::from_be_bytes(b)
    }
}

// ─── VMess data stream (AES-128-GCM chunked) ─────────────────────────────────

/// Read-side state machine for incoming VMess AEAD data.
enum RdState {
    /// Waiting for the 18-byte AEAD response-header length (2 + 16 GCM tag).
    RespHeaderLen,
    /// Waiting for `n + 16` response-header payload bytes.
    RespHeaderPayload(usize),
    /// Waiting for 2 length bytes to accumulate in `raw_buf`.
    Len,
    /// Waiting for `needed` ciphertext bytes (`plaintext_len + 16` GCM tag).
    Data(usize),
}

/// Async stream wrapper that transparently encodes writes as VMess AES-128-GCM
/// data chunks and decodes incoming VMess chunks on reads.
///
/// Wire format per chunk:
/// ```text
/// [2B masked length (plaintext size)] [ciphertext (plaintext_len + 16B GCM tag)]
/// ```
pub struct VmessDataStream {
    inner: BoxStream,

    // ── Uplink (write path) ────────────────────────────────────────────────
    /// Keyed AES-128-GCM cipher (key schedule computed once).
    up_cipher: Aes128Gcm,
    /// Nonce base = `data_iv[2..12]`; the per-chunk nonce is
    /// `[u16 BE counter][base]` (Xray `GenerateChunkNonce`).
    up_nonce_base: [u8; 10],
    up_count: u16,
    up_masker: LengthMasker,
    /// Encoded frame bytes waiting to be drained to the inner stream.
    up_pending: Vec<u8>,
    up_offset: usize,

    // ── Downlink (read path) ───────────────────────────────────────────────
    /// Response body key / IV (the raw `sha256`-derived values) — used to
    /// decrypt the VMess AEAD response header that a real server sends before
    /// the first data chunk.
    dn_key: [u8; 16],
    dn_iv: [u8; 16],
    /// Keyed AES-128-GCM cipher (key schedule computed once).
    dn_cipher: Aes128Gcm,
    /// Nonce base = `sha256(data_iv)[2..12]`; per-chunk nonce is
    /// `[u16 BE counter][base]`.
    dn_nonce_base: [u8; 10],
    dn_count: u16,
    dn_masker: LengthMasker,
    /// Raw bytes pulled from the inner stream, pending frame parsing.
    raw_buf: BytesMut,
    /// Decrypted plaintext ready to serve to the caller.
    plain: Bytes,
    plain_off: usize,
    rd_state: RdState,
}

impl VmessDataStream {
    /// Construct a new stream from an established connection.
    ///
    /// * `inner` — the underlying transport (TCP, TLS, or WS) after the AEAD header
    /// * `data_key` / `data_iv` — 16-byte values from the VMess request header
    pub fn new(inner: BoxStream, data_key: [u8; 16], data_iv: [u8; 16]) -> Self {
        // Uplink: key = data_key, nonce base = data_iv[2..12], masker seeded
        // with data_iv.
        let up_cipher =
            Aes128Gcm::new_from_slice(&data_key).expect("VMess data key is always 16 bytes");
        let mut up_nonce_base = [0u8; 10];
        up_nonce_base.copy_from_slice(&data_iv[2..12]);
        let up_masker = LengthMasker::new(&data_iv);

        // Downlink: key = sha256(data_key)[0..16], nonce base =
        // sha256(data_iv)[2..12].
        let dk_hash = sha256(&data_key);
        let div_hash = sha256(&data_iv);
        let mut dn_key = [0u8; 16];
        dn_key.copy_from_slice(&dk_hash[..16]);
        let dn_cipher =
            Aes128Gcm::new_from_slice(&dn_key).expect("VMess downlink key is always 16 bytes");
        let mut dn_iv = [0u8; 16];
        dn_iv.copy_from_slice(&div_hash[..16]);
        let mut dn_nonce_base = [0u8; 10];
        dn_nonce_base.copy_from_slice(&div_hash[2..12]);
        let dn_masker = LengthMasker::new(&div_hash[..16]);

        VmessDataStream {
            inner,
            up_cipher,
            up_nonce_base,
            up_count: 0,
            up_masker,
            up_pending: Vec::new(),
            up_offset: 0,
            dn_key,
            dn_iv,
            dn_cipher,
            dn_nonce_base,
            dn_count: 0,
            dn_masker,
            raw_buf: BytesMut::new(),
            plain: Bytes::new(),
            plain_off: 0,
            rd_state: RdState::RespHeaderLen,
        }
    }

    /// Build the 12-byte AES-GCM nonce for chunk `count`:
    /// `[2-byte big-endian counter][nonce base]` — Xray `GenerateChunkNonce`
    /// overwrites the first two bytes of the IV with the chunk counter.
    fn make_nonce(count: u16, base: &[u8; 10]) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..2].copy_from_slice(&count.to_be_bytes());
        n[2..].copy_from_slice(base);
        n
    }

    /// Skip the VMess AEAD response-header handshake on the read path.
    ///
    /// A real server sends a response header before the first data chunk, so
    /// [`VmessDataStream`] parses it by default (as the client side of a
    /// connection).  A stream used as the *server* side of a loopback relay
    /// reads plain request chunks instead and must opt out.
    pub fn skip_response_header(&mut self) {
        self.rd_state = RdState::Len;
    }

    /// Encrypt one VMess data chunk, appending the wire frame to `out`:
    /// `[2B masked length][ciphertext (plaintext_len + 16B GCM tag)]`.
    ///
    /// The masked length encodes `plaintext_len + 16` (the GCM tag is part of
    /// the chunk size, per Xray's `AuthenticationWriter`), and the length mask
    /// is the next 2 bytes of the SHAKE-128 stream seeded with the data IV.
    /// The AES-GCM nonce is `[u16 BE counter][data_iv[2..12]]` (Xray
    /// `GenerateChunkNonce`), advancing the counter per chunk.
    ///
    /// Uses the cached key schedule and only appends to `out`, so the relay
    /// builds each frame with zero per-chunk allocations.
    pub fn encrypt_chunk(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let masked_len = ((plaintext.len() + 16) as u16) ^ self.up_masker.mask();
        out.reserve(2 + plaintext.len() + 16);
        out.extend_from_slice(&masked_len.to_be_bytes());
        let nonce_bytes = Self::make_nonce(self.up_count, &self.up_nonce_base);
        out.extend_from_slice(plaintext);
        let tag = self
            .up_cipher
            .encrypt_in_place_detached(GcmNonce::from_slice(&nonce_bytes), b"", &mut out[2..])
            .map_err(|e| io::Error::other(format!("vmess encrypt: {e}")))?;
        out.extend_from_slice(&tag);
        self.up_count = self.up_count.wrapping_add(1);
        Ok(())
    }

    /// Decrypt one VMess data chunk in place: `ciphertext` holds
    /// `[ciphertext (len-16)][16B GCM tag]` on entry and `len - 16` plaintext
    /// bytes on success (the tag bytes at the tail are left untouched).
    pub fn decrypt_chunk(&mut self, ciphertext: &mut [u8]) -> io::Result<()> {
        if ciphertext.len() < 16 {
            return Err(io::Error::other("vmess: chunk shorter than GCM tag"));
        }
        let ct_len = ciphertext.len() - 16;
        let nonce_bytes = Self::make_nonce(self.dn_count, &self.dn_nonce_base);
        let (ct, tag) = ciphertext.split_at_mut(ct_len);
        let tag_arr: &GenericArray<u8, U16> = GenericArray::from_slice(&tag[..16]);
        self.dn_cipher
            .decrypt_in_place_detached(GcmNonce::from_slice(&nonce_bytes), b"", ct, tag_arr)
            .map_err(|e| io::Error::other(format!("vmess decrypt: {e}")))?;
        self.dn_count = self.dn_count.wrapping_add(1);
        Ok(())
    }
}

impl AsyncRead for VmessDataStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        loop {
            // Serve any buffered plaintext first.
            if this.plain_off < this.plain.len() {
                let n = (this.plain.len() - this.plain_off).min(buf.remaining());
                buf.put_slice(&this.plain[this.plain_off..this.plain_off + n]);
                this.plain_off += n;
                return Poll::Ready(Ok(()));
            }

            // Process raw_buf according to the current state.
            match this.rd_state {
                RdState::RespHeaderLen => {
                    // 18 bytes = 2-byte payload length + 16-byte GCM tag.
                    if this.raw_buf.len() >= 18 {
                        let len_ct = this.raw_buf.split_to(18);
                        use aes_gcm::aead::Aead as _;
                        let key = kdf(&this.dn_key, &[b"AEAD Resp Header Len Key"]);
                        let iv = kdf(&this.dn_iv, &[b"AEAD Resp Header Len IV"]);
                        let cipher = Aes128Gcm::new_from_slice(&key[..16]).expect("16-byte key");
                        let pt = cipher
                            .decrypt(GcmNonce::from_slice(&iv[..12]), len_ct.as_ref())
                            .map_err(|_| io::Error::other("vmess: bad response header length"))?;
                        let payload_len = u16::from_be_bytes([pt[0], pt[1]]) as usize;
                        this.rd_state = RdState::RespHeaderPayload(payload_len);
                        continue;
                    }
                }
                RdState::RespHeaderPayload(n) => {
                    if this.raw_buf.len() >= n + 16 {
                        let payload_ct = this.raw_buf.split_to(n + 16);
                        use aes_gcm::aead::Aead as _;
                        let key = kdf(&this.dn_key, &[b"AEAD Resp Header Key"]);
                        let iv = kdf(&this.dn_iv, &[b"AEAD Resp Header IV"]);
                        let cipher = Aes128Gcm::new_from_slice(&key[..16]).expect("16-byte key");
                        // Response payload carries the echoed response-auth +
                        // command bytes; we only need to consume (authenticate)
                        // it, so discard the plaintext.
                        let _ = cipher
                            .decrypt(GcmNonce::from_slice(&iv[..12]), payload_ct.as_ref())
                            .map_err(|_| io::Error::other("vmess: bad response header"))?;
                        this.rd_state = RdState::Len;
                        continue;
                    }
                }
                RdState::Len => {
                    if this.raw_buf.len() >= 2 {
                        let masked = u16::from_be_bytes([this.raw_buf[0], this.raw_buf[1]]);
                        let _ = this.raw_buf.split_to(2);
                        // The masked length encodes plaintext + 16 (GCM tag).
                        let needed = (masked ^ this.dn_masker.mask()) as usize;
                        if needed < 16 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "vmess: chunk length shorter than GCM tag",
                            )));
                        }
                        this.rd_state = RdState::Data(needed);
                        continue;
                    }
                }
                RdState::Data(needed) => {
                    if this.raw_buf.len() >= needed {
                        // Split off ciphertext + tag and decrypt in place;
                        // then drop the tag tail, keeping the plaintext prefix.
                        let mut ct = this.raw_buf.split_to(needed);
                        this.decrypt_chunk(&mut ct)?;
                        let _ = ct.split_off(ct.len() - 16);
                        this.plain = ct.freeze();
                        this.plain_off = 0;
                        this.rd_state = RdState::Len;
                        continue;
                    }
                }
            }

            // Pull more bytes from the inner stream.
            let mut tmp = [0u8; 8192];
            let mut tmp_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut tmp_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = tmp_buf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(())); // EOF
                    }
                    this.raw_buf.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for VmessDataStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        // Drain any previously encoded but unwritten frame.
        while this.up_offset < this.up_pending.len() {
            let n = ready!(
                Pin::new(&mut this.inner).poll_write(cx, &this.up_pending[this.up_offset..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "vmess: inner write returned 0",
                )));
            }
            this.up_offset += n;
        }
        this.up_pending.clear();
        this.up_offset = 0;

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Encode up to MAX_CHUNK bytes as one AES-128-GCM chunk.
        let chunk = &buf[..buf.len().min(MAX_CHUNK)];
        let mut pending = std::mem::take(&mut this.up_pending);
        this.encrypt_chunk(chunk, &mut pending)?;
        this.up_pending = pending;

        // Start draining the new frame (may not complete in one poll).
        while this.up_offset < this.up_pending.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.up_pending[this.up_offset..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess: inner write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => this.up_offset += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Ready(Ok(chunk.len())),
            }
        }
        this.up_pending.clear();
        this.up_offset = 0;

        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.up_offset < this.up_pending.len() {
            let n = ready!(
                Pin::new(&mut this.inner).poll_write(cx, &this.up_pending[this.up_offset..])
            )?;
            this.up_offset += n;
        }
        this.up_pending.clear();
        this.up_offset = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ─── Public API ───────────────────────────────────────────────────────────────

/// Establish a VMess proxy tunnel.
///
/// Dispatches on `entry.extra["net"]` (transport type: `"tcp"`, `"ws"`/`"websocket"`)
/// and `entry.extra["tls"]` (security: `"tls"`, `"none"`).  After the transport
/// is established the VMess AEAD header is sent and a [`VmessDataStream`] is
/// returned that transparently encodes all subsequent writes as AES-128-GCM
/// chunks and decodes incoming chunks on reads.
///
/// # Arguments
///
/// * `stream` — established TCP connection to the VMess proxy
/// * `target` — ultimate destination the server should forward to
/// * `entry` — proxy configuration; `username` must be the user UUID
/// * `tls_skip_verify` — skip TLS certificate verification
///
/// # Errors
///
/// Returns an error if transport setup, TLS, UUID parsing, or stream I/O fails.
pub async fn connect(
    stream: BoxStream,
    target: &Target,
    entry: &ProxyEntry,
    tls_skip_verify: bool,
) -> Result<BoxStream> {
    let uuid = entry
        .username
        .as_deref()
        .ok_or_else(|| anyhow!("vmess: missing UUID"))?;
    let transport = entry.extra.get("net").map(|s| s.as_str()).unwrap_or("tcp");
    // Legacy JSON uses the "tls" key; UUID-style share-links use "security".
    // When neither is present, infer TLS from the port for WS/httpupgrade transports
    // (same heuristic as the VLESS implementation).
    let tls_val = entry
        .extra
        .get("tls")
        .or_else(|| entry.extra.get("security"))
        .map(|s| s.as_str());
    let use_tls = match tls_val {
        Some("tls") | Some("auto") => true,
        Some(_) => false,
        None => match transport {
            "ws" | "websocket" | "httpupgrade" => tls::is_tls_port(entry.port),
            _ => false,
        },
    };
    // Resolve TLS SNI: sni param → host param → proxy address.
    // Non-ASCII values (e.g. emoji watermarks injected by aggregators) are skipped.
    let sni_raw = entry.extra.get("sni").map(|s| s.as_str()).unwrap_or("");
    let host_raw = entry.extra.get("host").map(|s| s.as_str()).unwrap_or("");
    let sni = [sni_raw, host_raw, entry.addr.as_str()]
        .into_iter()
        .find(|s| !s.is_empty() && s.is_ascii() && !s.contains('/'))
        .unwrap_or(entry.addr.as_str());
    let path = entry.extra.get("path").map(|s| s.as_str()).unwrap_or("/");
    // WS Host header: prefer the explicit host param; fall back to sni.
    let host_header = if !host_raw.is_empty() && host_raw.is_ascii() {
        host_raw
    } else {
        sni
    };

    let transport_stream: BoxStream = match transport {
        "ws" | "websocket" => {
            Box::new(vless_ws::connect(stream, sni, path, host_header, use_tls).await?)
        }
        "httpupgrade" => {
            vless_ws::connect_httpupgrade(stream, sni, path, host_header, use_tls).await?
        }
        // Raw TCP with optional TLS.
        _ => {
            if use_tls {
                let connector = if tls_skip_verify {
                    tls::insecure_connector()
                } else {
                    tls::verifying_connector()?
                };
                let domain = tls::server_name(sni).context("vmess: TLS SNI")?;
                Box::new(
                    connector
                        .connect(domain, stream)
                        .await
                        .context("vmess: TLS handshake")?,
                )
            } else {
                stream
            }
        }
    };

    send_aead_header_with_stream(transport_stream, target, uuid).await
}

/// Establish a raw VMess AEAD tunnel **without** data-stream encryption.
///
/// Sends the AEAD authentication header and returns the underlying stream
/// without wrapping it in [`VmessDataStream`].  Used by unit tests that
/// exercise header parsing against a plain-copy test server.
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

    let (rand_bytes, nonce): ([u8; 4], [u8; 8]) = {
        let mut rng = rand::thread_rng();
        (rng.gen(), rng.gen())
    };

    let auth_id_plain = build_auth_id_plain(timestamp, &rand_bytes);
    let e_auid = aes_ecb_encrypt_block(&auth_id_plain, &auth_key);

    let (header_plain, _data_key, _data_iv) = build_request_header(target)?;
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
/// with older servers.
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

// ─── Internal helpers ─────────────────────────────────────────────────────────

/// Send AEAD header and wrap the stream in [`VmessDataStream`] (AES-128-GCM chunks).
async fn send_aead_header_with_stream(
    stream: BoxStream,
    target: &Target,
    uuid_str: &str,
) -> Result<BoxStream> {
    let mut stream = stream;
    let uuid_bytes: [u8; 16] = parse_uuid(uuid_str)?;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system time")?
        .as_secs();

    let cmd_key = compute_cmd_key(&uuid_bytes);
    let auth_key_vec = kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
    let auth_key: [u8; 16] = auth_key_vec[..16].try_into().expect("auth key length");

    let (rand_bytes, nonce): ([u8; 4], [u8; 8]) = {
        let mut rng = rand::thread_rng();
        (rng.gen(), rng.gen())
    };

    let auth_id_plain = build_auth_id_plain(timestamp, &rand_bytes);
    let e_auid = aes_ecb_encrypt_block(&auth_id_plain, &auth_key);

    let (header_plain, data_key, data_iv) = build_request_header(target)?;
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

    Ok(Box::new(VmessDataStream::new(stream, data_key, data_iv)))
}

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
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
    use md5::Digest;
    let mut hasher = md5::Md5::new();
    md5::Digest::update(&mut hasher, uuid);
    md5::Digest::update(&mut hasher, b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    let mut key = [0u8; 16];
    key.copy_from_slice(&hasher.finalize());
    key
}

/// Xray-core's VMess AEAD KDF (XTLS/Xray-core, proxy/vmess/aead/kdf.go).
///
/// This differs from the classic v2ray KDF.  Each path step builds a nested
/// HMAC over the previous one, so with `G_0(x) = HMAC-SHA256("VMess AEAD KDF",
/// x)` and `ipad_i`/`opad_i` being the path element zero-padded to the SHA-256
/// block size then XORed with 0x36 / 0x5c:
///
/// ```text
/// G_i(m) = G_{i-1}( opad_i || G_{i-1}( ipad_i || m ) )
/// ```
///
/// and `KDF(key, path) = G_n(key)`.
///
/// Verified byte-for-byte against the real Xray-core package (see
/// `test_auth_id_matches_xray_reference`, which asserts five authoritative
/// vectors including the 1-, and 3-path header keys/IVs).
fn kdf(key: &[u8], paths: &[&[u8]]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    fn base_hmac(msg: &[u8]) -> [u8; 32] {
        let mut m = <HmacSha256 as Mac>::new_from_slice(b"VMess AEAD KDF").expect("HMAC init");
        Mac::update(&mut m, msg);
        m.finalize().into_bytes().into()
    }

    fn pad_xor(v: &[u8], x: u8) -> [u8; 64] {
        let mut pad = [x; 64];
        for (i, b) in v.iter().take(64).enumerate() {
            pad[i] = b ^ x;
        }
        pad
    }

    fn g(i: usize, msg: &[u8], paths: &[&[u8]]) -> Vec<u8> {
        if i == 0 {
            return base_hmac(msg).to_vec();
        }
        let v = paths[i - 1];
        let ipad = pad_xor(v, 0x36);
        let opad = pad_xor(v, 0x5c);
        let mut buf = Vec::with_capacity(64 + msg.len());
        buf.extend_from_slice(&ipad);
        buf.extend_from_slice(msg);
        let inner = g(i - 1, &buf, paths);
        buf.clear();
        buf.extend_from_slice(&opad);
        buf.extend_from_slice(&inner);
        g(i - 1, &buf, paths)
    }

    g(paths.len(), key, paths)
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
    use aes_gcm::aead::{generic_array::GenericArray, Aead, KeyInit as _, Payload};
    let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).context("invalid AES-GCM key")?;
    let nonce_arr = GenericArray::from_slice(nonce);
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    cipher
        .encrypt(nonce_arr, payload)
        .map_err(|e| anyhow!("AES-GCM encrypt: {}", e))
}

/// Build the VMess AEAD request header, returning `(header_bytes, data_key, data_iv)`.
pub fn build_request_header(target: &Target) -> Result<(Vec<u8>, [u8; 16], [u8; 16])> {
    let mut rng = rand::thread_rng();

    let data_iv: [u8; 16] = rng.gen();
    let data_key: [u8; 16] = rng.gen();
    let response_auth: u8 = rng.gen();

    // options = ChunkStream(0x01) | ChunkMasking(0x04).  Per Xray's
    // RequestOption bits: 0x01 ChunkStream, 0x04 ChunkMasking, 0x08
    // GlobalPadding.  ChunkMasking enables the SHAKE-128 length mask; we do
    // NOT set GlobalPadding, so chunks carry no trailing random padding.
    let options: u8 = 0x05;
    let padding_len: u8 = rng.gen_range(0..16);
    // security = AES-128-GCM (0x03)
    let security: u8 = 0x03;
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

    Ok((plaintext, data_key, data_iv))
}

/// Build a VMess AEAD response header (server → client) using the response
/// body key/IV (`sha256`-derived).  `payload` is the plaintext response header
/// (typically `[0x00 version][echoed response-auth][0x00 0x00]`); the two AEAD
/// sections (length + payload) are appended, matching Xray's
/// `ServerSession.EncodeResponseHeader`.
pub fn build_response_header(dn_key: &[u8; 16], dn_iv: &[u8; 16], payload: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::{Aead, Payload};
    let len_key = kdf(dn_key, &[b"AEAD Resp Header Len Key"]);
    let len_iv = kdf(dn_iv, &[b"AEAD Resp Header Len IV"]);
    let cipher = Aes128Gcm::new_from_slice(&len_key[..16]).expect("16-byte key");
    let len_ct = cipher
        .encrypt(
            GcmNonce::from_slice(&len_iv[..12]),
            (payload.len() as u16).to_be_bytes().as_slice(),
        )
        .expect("response header length encrypt");

    let pay_key = kdf(dn_key, &[b"AEAD Resp Header Key"]);
    let pay_iv = kdf(dn_iv, &[b"AEAD Resp Header IV"]);
    let cipher = Aes128Gcm::new_from_slice(&pay_key[..16]).expect("16-byte key");
    let pay_ct = cipher
        .encrypt(
            GcmNonce::from_slice(&pay_iv[..12]),
            Payload {
                msg: payload,
                aad: b"",
            },
        )
        .expect("response header payload encrypt");

    let mut out = Vec::with_capacity(len_ct.len() + pay_ct.len());
    out.extend_from_slice(&len_ct);
    out.extend_from_slice(&pay_ct);
    out
}

fn build_auth_token_md5(uuid: &[u8; 16], timestamp: u64) -> [u8; 16] {
    use hmac::{Hmac, Mac};
    type HmacMd5 = Hmac<md5::Md5>;

    let ts_bytes = timestamp.to_be_bytes();
    let mut mac = <HmacMd5 as Mac>::new_from_slice(uuid).expect("HMAC can take key of any size");
    Mac::update(&mut mac, &ts_bytes);
    let result = mac.finalize();
    let mut token = [0u8; 16];
    token.copy_from_slice(&result.into_bytes());
    token
}

fn build_request_header_md5(uuid: &[u8; 16], timestamp: u64, target: &Target) -> Result<Vec<u8>> {
    use md5::Digest;
    let mut key = [0u8; 16];
    {
        let mut hasher = md5::Md5::new();
        Digest::update(&mut hasher, uuid);
        Digest::update(&mut hasher, b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        key.copy_from_slice(&hasher.finalize());
    }

    let mut iv = [0u8; 16];
    {
        let ts_be = timestamp.to_be_bytes();
        let mut hasher = md5::Md5::new();
        Digest::update(&mut hasher, ts_be);
        Digest::update(&mut hasher, ts_be);
        Digest::update(&mut hasher, ts_be);
        Digest::update(&mut hasher, ts_be);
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

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Cross-check against the real Xray-core package (XTLS/Xray-core
    /// v26.3.27): `NewID` (common/protocol/id.go), `KDF`/`KDF16`
    /// (proxy/vmess/aead/kdf.go), `CreateAuthID` (aead/authid.go).  Values are
    /// the authoritative output for UUID 6873ada6-be81-4e69-818a-699552ab63e2,
    /// a fixed e_auid `1122..ff00` and nonce `0a0b..1011`:
    ///   cmdKey          = abcd8e59fb7ffac0412e29b0741bafaa
    ///   authKey(1-path) = 7123231f792a463a8881660f4b5d779d
    ///   k16 len-key     = a85dd31521091db0b104f963750dd080
    ///   k16 len-iv      = 09b0e8ff25ac2d9049dd73549c60ffed
    ///   k16 hdr-key     = 759395837af5927df7f4188871b12deb
    ///   k16 hdr-iv      = a49131ac86ae9ca8bdc0d06df6356723
    ///   authID(ts,deadbeef) = 0f5e3ae90138b93a84dc7dee677d2774
    #[test]
    fn test_auth_id_matches_xray_reference() {
        let uuid = parse_uuid("6873ada6-be81-4e69-818a-699552ab63e2").unwrap();
        let cmd_key = compute_cmd_key(&uuid);
        assert_eq!(cmd_key, hex("abcd8e59fb7ffac0412e29b0741bafaa"));

        let auth_key_vec = kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
        let auth_key: [u8; 16] = auth_key_vec[..16].try_into().unwrap();
        assert_eq!(auth_key, hex("7123231f792a463a8881660f4b5d779d"));

        let e_auid = [
            0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00,
        ];
        let nonce = [0x0au8, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11];
        let len_key = kdf(
            &cmd_key,
            &[b"VMess Header AEAD Key_Length", &e_auid, &nonce],
        );
        assert_eq!(&len_key[..16], &hex("a85dd31521091db0b104f963750dd080"));
        let len_iv = kdf(
            &cmd_key,
            &[b"VMess Header AEAD Nonce_Length", &e_auid, &nonce],
        );
        assert_eq!(&len_iv[..16], &hex("09b0e8ff25ac2d9049dd73549c60ffed"));
        let hdr_key = kdf(&cmd_key, &[b"VMess Header AEAD Key", &e_auid, &nonce]);
        assert_eq!(&hdr_key[..16], &hex("759395837af5927df7f4188871b12deb"));
        let hdr_iv = kdf(&cmd_key, &[b"VMess Header AEAD Nonce", &e_auid, &nonce]);
        assert_eq!(&hdr_iv[..16], &hex("a49131ac86ae9ca8bdc0d06df6356723"));

        let auth_id_plain = build_auth_id_plain(1_752_343_210, &[0xde, 0xad, 0xbe, 0xef]);
        let e_auid_out = aes_ecb_encrypt_block(&auth_id_plain, &auth_key);
        // plaintext 000000006872a2aadeadbeef30b7f7f7 under the verified auth key.
        assert_eq!(e_auid_out, hex("0f5e3ae90138b93a84dc7dee677d2774"));
    }

    fn hex(s: &str) -> [u8; 16] {
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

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

    /// Verify that VmessDataStream round-trips data: writing through the stream
    /// and reading from the other end produces the original bytes.
    #[tokio::test]
    async fn test_vmess_data_stream_roundtrip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let data_key: [u8; 16] = [0x42; 16];
        let data_iv: [u8; 16] = [0x17; 16];

        // Server side: decode chunks and echo back.
        let server_key = data_key;
        let server_iv = data_iv;
        tokio::spawn(async move {
            let (conn, _) = listener.accept().await.unwrap();
            let conn: BoxStream = Box::new(conn);
            // Server uses swapped key/iv: it reads what we write and writes what we read.
            // For a loopback echo, server uses same key/iv (echoes encrypted data).
            // Build a server-side VmessDataStream that mirrors the client.
            let dk_hash = sha256(&server_key);
            let div_hash = sha256(&server_iv);
            let server_dn_key = server_key; // same as client up_key
            let server_dn_iv = server_iv;
            let server_up_key: [u8; 16] = dk_hash[..16].try_into().unwrap();
            let server_up_iv: [u8; 16] = div_hash[..16].try_into().unwrap();

            // Manually decode one chunk and re-encode as response.
            let mut vs = VmessDataStream::new(conn, server_up_key, server_up_iv);
            // This stream is the *server* side of the loopback relay: it reads
            // plain request chunks (no response header precedes them).
            vs.skip_response_header();
            // Override downlink state to match what client sent.
            vs.dn_cipher =
                Aes128Gcm::new_from_slice(&server_dn_key).expect("server downlink key is 16 bytes");
            vs.dn_nonce_base.copy_from_slice(&server_dn_iv[2..12]);
            vs.dn_masker = LengthMasker::new(&server_dn_iv);

            let mut buf = [0u8; 64];
            let n = vs.read(&mut buf).await.unwrap();
            vs.write_all(&buf[..n]).await.unwrap();
            vs.flush().await.unwrap();
        });

        let client_conn: BoxStream = Box::new(TcpStream::connect(addr).await.unwrap());
        let mut client = VmessDataStream::new(client_conn, data_key, data_iv);
        client.skip_response_header(); // loopback peer sends no response header

        client.write_all(b"hello vmess").await.unwrap();
        client.flush().await.unwrap();
        let mut resp = [0u8; 11];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"hello vmess");
    }

    /// Verify LengthMasker produces different masks for different seeds.
    #[test]
    fn test_length_masker_different_seeds() {
        let mut m1 = LengthMasker::new(b"seed_a");
        let mut m2 = LengthMasker::new(b"seed_b");
        assert_ne!(m1.mask(), m2.mask());
    }

    /// The relay's downlink decrypts chunks the *server* uplink produced:
    /// server-up uses SHA-256-derived key/IV, client-down derives the same
    /// values inside `VmessDataStream::new`. Exercise that pairing directly
    /// (no sockets — pure in-memory chunk round trip).
    #[test]
    fn test_downlink_decrypts_server_uplink_chunks() {
        let data_key = [0x42u8; 16];
        let data_iv = [0x17u8; 16];
        let dk_hash = sha256(&data_key);
        let div_hash = sha256(&data_iv);
        let srv_key: [u8; 16] = dk_hash[..16].try_into().unwrap();
        let srv_iv: [u8; 16] = div_hash[..16].try_into().unwrap();

        let mut server = VmessDataStream::new(Box::new(tokio::io::duplex(1).0), srv_key, srv_iv);
        let mut client = VmessDataStream::new(Box::new(tokio::io::duplex(1).0), data_key, data_iv);

        eprintln!("client dn_nonce_base={:02x?}", client.dn_nonce_base);
        let mut frame = Vec::new();
        server.encrypt_chunk(b"ping", &mut frame).unwrap();

        // 1) Fresh Aead::decrypt — the pre-optimization path.  First chunk
        // nonce = [0x0000][srv_iv[2..12]] (Xray GenerateChunkNonce).
        use aes_gcm::aead::Aead as _;
        let nonce_bytes = VmessDataStream::make_nonce(0, &srv_iv[2..12].try_into().unwrap());
        let fresh = Aes128Gcm::new_from_slice(&srv_key)
            .unwrap()
            .decrypt(GcmNonce::from_slice(&nonce_bytes), &frame[2..])
            .expect("fresh Aead::decrypt must succeed");
        assert_eq!(fresh, b"ping");

        // 2) The stream's in-place decrypt (contract: ct+tag, no length prefix
        // — poll_read consumes the masked length before calling it).
        let mut buf = frame[2..].to_vec();
        client.decrypt_chunk(&mut buf).unwrap();
        assert_eq!(&buf[..4], b"ping");

        // A second chunk with advanced counters must also pair.
        let mut frame2 = Vec::new();
        server.encrypt_chunk(b"pong", &mut frame2).unwrap();
        let mut buf2 = frame2[2..].to_vec();
        client.decrypt_chunk(&mut buf2).unwrap();
        assert_eq!(&buf2[..4], b"pong");
    }
}
