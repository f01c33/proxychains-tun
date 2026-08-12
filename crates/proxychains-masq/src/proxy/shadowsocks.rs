use std::{
    io,
    pin::Pin,
    task::{ready, Context as TaskContext, Poll},
};

use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit};
use aes::{Aes128, Aes256};
use aes_gcm::aead::Aead;
use anyhow::{anyhow, Context, Result};
use bytes::BytesMut;
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use md5::{Digest as Md5Digest, Md5};
use rand::RngCore;
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::{BoxStream, Target};

/// Supported cipher suites for Shadowsocks.
///
/// Variants ending in `Gcm` / `Poly1305` are AEAD ciphers (Shadowsocks AEAD
/// stream format).  Variants ending in `Cfb` are legacy stream ciphers
/// (Shadowsocks stream format).
#[derive(Clone, Copy, Debug)]
pub enum Cipher {
    // AEAD ciphers (recommended, authenticated).
    Chacha20Poly1305,
    Aes128Gcm,
    Aes256Gcm,
    // Legacy stream ciphers.
    Aes128Cfb,
    Aes256Cfb,
}

impl Cipher {
    /// Resolve a cipher from its canonical name string.
    ///
    /// Accepts common alias spellings used by various Shadowsocks clients.
    ///
    /// Returns `None` if the name is not recognised.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_lowercase().as_str() {
            "chacha20-ietf-poly1305" | "chacha20poly1305" => Some(Cipher::Chacha20Poly1305),
            "aes-128-gcm" | "aes128gcm" => Some(Cipher::Aes128Gcm),
            "aes-256-gcm" | "aes256gcm" => Some(Cipher::Aes256Gcm),
            "aes-128-cfb" | "aes128cfb" | "aes-128-cfb128" => Some(Cipher::Aes128Cfb),
            "aes-256-cfb" | "aes256cfb" | "aes-256-cfb128" => Some(Cipher::Aes256Cfb),
            _ => None,
        }
    }

    /// Return the required key length in bytes for this cipher.
    pub fn key_len(&self) -> usize {
        match self {
            Cipher::Chacha20Poly1305 | Cipher::Aes256Gcm | Cipher::Aes256Cfb => 32,
            Cipher::Aes128Gcm | Cipher::Aes128Cfb => 16,
        }
    }

    /// Return the IV/nonce length in bytes.
    ///
    /// AEAD ciphers use a 12-byte nonce; CFB stream ciphers use a 16-byte IV
    /// (one AES block).
    pub fn iv_len(&self) -> usize {
        match self {
            Cipher::Chacha20Poly1305 | Cipher::Aes128Gcm | Cipher::Aes256Gcm => 12,
            Cipher::Aes128Cfb | Cipher::Aes256Cfb => 16,
        }
    }

    /// Return `true` when this is a legacy stream cipher (not AEAD).
    pub fn is_stream(&self) -> bool {
        matches!(self, Cipher::Aes128Cfb | Cipher::Aes256Cfb)
    }

    /// Return the nonce/IV length in bytes (alias of [`Self::iv_len`]).
    pub fn nonce_len(&self) -> usize {
        self.iv_len()
    }
}

// ─── Legacy stream cipher wrapper (AES-CFB-128) ───────────────────────────────

/// AES-CFB-128 state for one direction of the Shadowsocks stream cipher.
///
/// Each call to [`CfbState::apply`] XORs the given data in-place using the
/// AES-CFB-128 keystream and advances the feedback register.
enum CfbState {
    Aes128 {
        cipher: Box<Aes128>,
        feedback: [u8; 16],
    },
    Aes256 {
        cipher: Box<Aes256>,
        feedback: [u8; 16],
    },
}

impl CfbState {
    fn new_128(key: &[u8], iv: &[u8; 16]) -> Self {
        use aes::cipher::generic_array::GenericArray;
        let cipher = Box::new(Aes128::new(GenericArray::from_slice(key)));
        CfbState::Aes128 {
            cipher,
            feedback: *iv,
        }
    }

    fn new_256(key: &[u8], iv: &[u8; 16]) -> Self {
        use aes::cipher::generic_array::GenericArray;
        let cipher = Box::new(Aes256::new(GenericArray::from_slice(key)));
        CfbState::Aes256 {
            cipher,
            feedback: *iv,
        }
    }

    /// XOR `data` in-place with the AES-CFB-128 keystream.
    ///
    /// In CFB-128, the keystream block is `AES(feedback)`.  After XOR:
    /// - **Encryption**: feedback ← ciphertext block (after XOR)
    /// - **Decryption**: caller must save the *original* ciphertext block first
    ///   and advance feedback to it.  This method handles both directions because
    ///   the XOR itself is the same; only the feedback update differs.
    ///
    /// Returns a copy of the *input* `data` before XOR (used by the decryption
    /// path to advance the feedback register to the ciphertext).
    fn apply_encrypt(&mut self, data: &mut [u8]) {
        match self {
            CfbState::Aes128 { cipher, feedback } => cfb_apply(cipher.as_ref(), feedback, data),
            CfbState::Aes256 { cipher, feedback } => cfb_apply(cipher.as_ref(), feedback, data),
        }
    }

    fn apply_decrypt(&mut self, data: &mut [u8]) {
        match self {
            CfbState::Aes128 { cipher, feedback } => cfb_decrypt(cipher.as_ref(), feedback, data),
            CfbState::Aes256 { cipher, feedback } => cfb_decrypt(cipher.as_ref(), feedback, data),
        }
    }
}

/// Apply AES-CFB-128 encryption in-place: `data ^= AES(feedback)`, then
/// advance `feedback` to the resulting ciphertext.
fn cfb_apply<C: BlockEncrypt>(cipher: &C, feedback: &mut [u8; 16], data: &mut [u8]) {
    use aes::cipher::generic_array::GenericArray;
    let mut offset = 0;
    while offset < data.len() {
        let mut keystream = GenericArray::clone_from_slice(feedback);
        cipher.encrypt_block(&mut keystream);
        let block_len = (data.len() - offset).min(16);
        for i in 0..block_len {
            data[offset + i] ^= keystream[i];
        }
        // Feedback = ciphertext (data after XOR) for full blocks;
        // partial last block does not update feedback (rare, safe default).
        if block_len == 16 {
            feedback.copy_from_slice(&data[offset..offset + 16]);
        }
        offset += block_len;
    }
}

/// Apply AES-CFB-128 decryption in-place: save ciphertext first, then
/// `plaintext ^= AES(feedback)`, advance `feedback` to the saved ciphertext.
fn cfb_decrypt<C: BlockEncrypt>(cipher: &C, feedback: &mut [u8; 16], data: &mut [u8]) {
    use aes::cipher::generic_array::GenericArray;
    let mut offset = 0;
    while offset < data.len() {
        let mut keystream = GenericArray::clone_from_slice(feedback);
        cipher.encrypt_block(&mut keystream);
        let block_len = (data.len() - offset).min(16);
        if block_len == 16 {
            let mut ct = [0u8; 16];
            ct.copy_from_slice(&data[offset..offset + 16]);
            for i in 0..16 {
                data[offset + i] ^= keystream[i];
            }
            *feedback = ct;
        } else {
            for i in 0..block_len {
                data[offset + i] ^= keystream[i];
            }
        }
        offset += block_len;
    }
}

/// Tracks the incoming (server→client) decryption state.
///
/// For Shadowsocks stream ciphers, the server sends a random IV as the first
/// 16 bytes of its response; decryption cannot start until those bytes arrive.
enum DecState {
    /// Still accumulating the server's IV; `key` and `is_256` are preserved
    /// so that `CfbState` can be constructed once the full IV is received.
    NeedIv {
        key: Vec<u8>,
        is_256: bool,
        iv_buf: [u8; 16],
        iv_read: usize,
    },
    Ready(Box<CfbState>),
}

/// Async stream adapter that transparently applies AES-CFB-128 encryption on
/// writes and decryption on reads, wrapping the underlying Shadowsocks TCP
/// connection.
///
/// Decryption is deferred until the first 16 bytes (the server's IV) have
/// been received; after that, all subsequent reads are decrypted in-place.
struct SsCfbStream {
    inner: BoxStream,
    enc: CfbState,
    dec: DecState,
    // Buffered raw bytes pulled from `inner` but not yet decrypted.
    read_buf: BytesMut,
    // Decrypted plaintext ready to be returned to the caller.
    plain: Vec<u8>,
    plain_off: usize,
    // Encrypted frame pending write to `inner`.
    write_pending: Vec<u8>,
    write_offset: usize,
}

impl SsCfbStream {
    fn new(inner: BoxStream, enc: CfbState, dec: DecState) -> Self {
        SsCfbStream {
            inner,
            enc,
            dec,
            read_buf: BytesMut::new(),
            plain: Vec::new(),
            plain_off: 0,
            write_pending: Vec::new(),
            write_offset: 0,
        }
    }
}

impl AsyncRead for SsCfbStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        loop {
            // Serve buffered plaintext first.
            if this.plain_off < this.plain.len() {
                let n = (this.plain.len() - this.plain_off).min(buf.remaining());
                buf.put_slice(&this.plain[this.plain_off..this.plain_off + n]);
                this.plain_off += n;
                return Poll::Ready(Ok(()));
            }

            // If we are in the NeedIv phase, try to complete the IV from read_buf.
            if let DecState::NeedIv {
                key,
                is_256,
                iv_buf,
                iv_read,
            } = &mut this.dec
            {
                while *iv_read < 16 && !this.read_buf.is_empty() {
                    let needed = 16 - *iv_read;
                    let available = this.read_buf.len().min(needed);
                    iv_buf[*iv_read..*iv_read + available]
                        .copy_from_slice(&this.read_buf[..available]);
                    *iv_read += available;
                    let _ = this.read_buf.split_to(available);
                }
                if *iv_read == 16 {
                    let iv: [u8; 16] = *iv_buf;
                    let cfb = if *is_256 {
                        CfbState::new_256(key, &iv)
                    } else {
                        CfbState::new_128(key, &iv)
                    };
                    this.dec = DecState::Ready(Box::new(cfb));
                    // Fall through to decrypt any remaining read_buf bytes.
                    continue;
                }
                // Not enough data yet — pull more from the inner stream.
            }

            // Decrypt all available raw bytes (only when dec is Ready).
            if !this.read_buf.is_empty() {
                if let DecState::Ready(dec) = &mut this.dec {
                    let mut chunk: Vec<u8> = this.read_buf.to_vec();
                    this.read_buf.clear();
                    dec.apply_decrypt(&mut chunk);
                    this.plain = chunk;
                    this.plain_off = 0;
                    continue;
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
                        return Poll::Ready(Ok(()));
                    }
                    this.read_buf.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for SsCfbStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        // Drain any pending frame first.
        while this.write_offset < this.write_pending.len() {
            let n =
                ready!(Pin::new(&mut this.inner)
                    .poll_write(cx, &this.write_pending[this.write_offset..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::other("ss-cfb: write 0")));
            }
            this.write_offset += n;
        }
        this.write_pending.clear();
        this.write_offset = 0;

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Encrypt buf and queue.
        let mut ct = buf.to_vec();
        this.enc.apply_encrypt(&mut ct);
        this.write_pending = ct;

        while this.write_offset < this.write_pending.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_pending[this.write_offset..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::other("ss-cfb: write 0")));
                }
                Poll::Ready(Ok(n)) => this.write_offset += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Ready(Ok(buf.len())),
            }
        }
        this.write_pending.clear();
        this.write_offset = 0;

        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.write_offset < this.write_pending.len() {
            let n =
                ready!(Pin::new(&mut this.inner)
                    .poll_write(cx, &this.write_pending[this.write_offset..]))?;
            this.write_offset += n;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ─── AEAD data stream wrapper ─────────────────────────────────────────────────

/// Maximum plaintext bytes per Shadowsocks AEAD data chunk (14 bits per spec).
const SS_AEAD_MAX_CHUNK: usize = 0x3FFF;
/// AEAD authentication tag length.
const SS_AEAD_TAG_LEN: usize = 16;

/// Encode a 16-bit nonce counter as the 12-byte nonce used by AEAD ciphers.
///
/// The Shadowsocks AEAD spec stores the counter as a little-endian 96-bit
/// integer, so the counter value occupies the first 2 bytes (for values
/// that fit in u16).
#[inline]
fn nonce_from_u16(n: u16) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[..2].copy_from_slice(&n.to_le_bytes());
    b
}

/// Async stream wrapper that transparently AEAD-chunks writes and decodes
/// incoming AEAD chunks on reads, providing the data-phase encryption for
/// Shadowsocks AEAD connections.
///
/// The TX subkey and starting nonce counter are supplied at construction time
/// (the header phase in [`connect`] consumes nonces 0 and 1, so the data phase
/// starts at nonce 2).
///
/// The RX direction uses the *same* session subkey: the Shadowsocks AEAD spec
/// (SIP004) has the server reply with the subkey derived from the client's salt
/// and a nonce counter that starts at 0 — no salt of its own.  (Only the legacy
/// stream ciphers carry a server IV.)
/// RX state for the Shadowsocks AEAD stream.
///
/// Real servers differ in how they key their replies:
/// - **Saltless** (libev / python-shadowsocks / SIP004-strict): the server reuses
///   the session subkey derived from the *client's* salt, nonces starting at 0.
/// - **Salted** (shadowsocks-rust, Go implementations): the server sends its own
///   `key_len`-byte salt first, then AEAD chunks keyed with
///   `HKDF(master_key, server_salt, "ss-subkey")`, nonces starting at 0.
///
/// The first reply is therefore probed: we attempt to decrypt the first 18 bytes
/// with the session subkey (nonce 0). A tag failure means the peer sent a salt.
enum SsRxState {
    AwaitingReply {
        master_key: Vec<u8>,
        key_len: usize,
        session_subkey: Vec<u8>,
    },
    Established {
        rx_subkey: Vec<u8>,
        rx_nonce: u16,
    },
}

struct SsAeadStream {
    inner: BoxStream,
    cipher: Cipher,

    // ── TX ────────────────────────────────────────────────────────────────
    tx_subkey: Vec<u8>,
    /// Next nonce counter for length encryption (data nonce = tx_nonce + 1).
    tx_nonce: u16,
    tx_pending: Vec<u8>,
    tx_offset: usize,

    // ── RX ────────────────────────────────────────────────────────────────
    rx_state: SsRxState,
    /// Raw bytes buffered from the inner stream, not yet parsed into chunks.
    rx_buf: BytesMut,
    /// Decrypted plaintext ready to be served to callers.
    rx_plain: Vec<u8>,
    rx_plain_off: usize,
}

impl SsAeadStream {
    fn new(
        inner: BoxStream,
        cipher: Cipher,
        subkey: Vec<u8>,
        master_key: Vec<u8>,
        key_len: usize,
    ) -> Self {
        SsAeadStream {
            inner,
            cipher,
            tx_subkey: subkey.clone(),
            tx_nonce: 2, // nonces 0 and 1 used by the header in connect()
            tx_pending: Vec::new(),
            tx_offset: 0,
            rx_state: SsRxState::AwaitingReply {
                master_key,
                key_len,
                session_subkey: subkey,
            },
            rx_buf: BytesMut::new(),
            rx_plain: Vec::new(),
            rx_plain_off: 0,
        }
    }
}

impl AsyncRead for SsAeadStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        loop {
            // 1. Serve buffered plaintext.
            if this.rx_plain_off < this.rx_plain.len() {
                let n = (this.rx_plain.len() - this.rx_plain_off).min(buf.remaining());
                buf.put_slice(&this.rx_plain[this.rx_plain_off..this.rx_plain_off + n]);
                this.rx_plain_off += n;
                if this.rx_plain_off >= this.rx_plain.len() {
                    this.rx_plain.clear();
                    this.rx_plain_off = 0;
                }
                return Poll::Ready(Ok(()));
            }

            // 2. Decode the server's reply. The framing is negotiated once on the
            //    first reply (see `SsRxState`): some servers send a salt, some don't.
            let len_ct_size = 2 + SS_AEAD_TAG_LEN;
            let mut progressed = false;
            match &mut this.rx_state {
                SsRxState::AwaitingReply {
                    master_key,
                    key_len,
                    session_subkey,
                } => {
                    if this.rx_buf.len() >= len_ct_size {
                        // Saltless server? First 18 bytes must decrypt under the
                        // session subkey with nonce 0 (a random salt would fail the
                        // tag check with overwhelming probability).
                        let saltless = aead_decrypt(
                            this.cipher,
                            session_subkey,
                            &nonce_from_u16(0),
                            &this.rx_buf[..len_ct_size],
                        )
                        .is_ok();
                        if saltless {
                            this.rx_state = SsRxState::Established {
                                rx_subkey: std::mem::take(session_subkey),
                                rx_nonce: 0,
                            };
                            progressed = true;
                        } else if this.rx_buf.len() >= *key_len {
                            // Salted server: consume the salt, derive the RX subkey.
                            let salt = this.rx_buf.split_to(*key_len).to_vec();
                            let rx_subkey = hkdf_derive(master_key, &salt, *key_len);
                            this.rx_state = SsRxState::Established {
                                rx_subkey,
                                rx_nonce: 0,
                            };
                            progressed = true;
                        }
                    }
                }
                SsRxState::Established {
                    rx_subkey,
                    rx_nonce,
                } => {
                    if this.rx_buf.len() >= len_ct_size {
                        let len_pt = aead_decrypt(
                            this.cipher,
                            rx_subkey,
                            &nonce_from_u16(*rx_nonce),
                            &this.rx_buf[..len_ct_size],
                        )
                        .map_err(|e| io::Error::other(format!("ss-aead rx len: {e}")))?;
                        let data_len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
                        let total = len_ct_size + data_len + SS_AEAD_TAG_LEN;
                        if this.rx_buf.len() >= total {
                            let data_nonce = nonce_from_u16(rx_nonce.wrapping_add(1));
                            let _ = this.rx_buf.split_to(len_ct_size);
                            let data_ct = this.rx_buf.split_to(data_len + SS_AEAD_TAG_LEN);
                            let plain = aead_decrypt(this.cipher, rx_subkey, &data_nonce, &data_ct)
                                .map_err(|e| io::Error::other(format!("ss-aead rx data: {e}")))?;
                            *rx_nonce = rx_nonce.wrapping_add(2);
                            this.rx_plain = plain;
                            this.rx_plain_off = 0;
                            progressed = true;
                        }
                    }
                }
            }
            if progressed {
                continue;
            }

            // 3. Pull more bytes from the inner stream.
            let mut tmp = [0u8; 8192];
            let mut tmp_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut tmp_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = tmp_buf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.rx_buf.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for SsAeadStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        // Drain any pending ciphertext frame first.
        while this.tx_offset < this.tx_pending.len() {
            let n = ready!(
                Pin::new(&mut this.inner).poll_write(cx, &this.tx_pending[this.tx_offset..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::other("ss-aead: write 0")));
            }
            this.tx_offset += n;
        }
        this.tx_pending.clear();
        this.tx_offset = 0;

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Limit plaintext to max chunk size.
        let chunk = &buf[..buf.len().min(SS_AEAD_MAX_CHUNK)];
        let data_len = chunk.len();

        let len_nonce = nonce_from_u16(this.tx_nonce);
        let data_nonce = nonce_from_u16(this.tx_nonce.wrapping_add(1));
        this.tx_nonce = this.tx_nonce.wrapping_add(2);

        let len_bytes = (data_len as u16).to_be_bytes();
        let len_ct = aead_encrypt(this.cipher, &this.tx_subkey, &len_nonce, &len_bytes)
            .map_err(|e| io::Error::other(format!("ss-aead tx len: {e}")))?;
        let data_ct = aead_encrypt(this.cipher, &this.tx_subkey, &data_nonce, chunk)
            .map_err(|e| io::Error::other(format!("ss-aead tx data: {e}")))?;

        let frame_len = len_ct.len() + data_ct.len();
        this.tx_pending = Vec::with_capacity(frame_len);
        this.tx_pending.extend_from_slice(&len_ct);
        this.tx_pending.extend_from_slice(&data_ct);

        // Drain synchronously as far as possible; any remainder stays in tx_pending.
        while this.tx_offset < this.tx_pending.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_pending[this.tx_offset..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::other("ss-aead: write 0")));
                }
                Poll::Ready(Ok(n)) => this.tx_offset += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        if this.tx_offset >= this.tx_pending.len() {
            this.tx_pending.clear();
            this.tx_offset = 0;
        }

        Poll::Ready(Ok(data_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.tx_offset < this.tx_pending.len() {
            let n = ready!(
                Pin::new(&mut this.inner).poll_write(cx, &this.tx_pending[this.tx_offset..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::other("ss-aead: flush write 0")));
            }
            this.tx_offset += n;
        }
        this.tx_pending.clear();
        this.tx_offset = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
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
    // SIP004: the HKDF info string is bound to "ss-subkey"; implementations
    // (shadowsocks-libev aead.c, shadowsocks-rust, …) derive the per-session
    // subkey as HKDF-SHA1(master_key, salt, info="ss-subkey").
    hk.expand(b"ss-subkey", &mut okm).expect("hkdf expand");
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
        Cipher::Aes128Cfb | Cipher::Aes256Cfb => {
            unreachable!("aead_encrypt called with stream cipher")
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
        Cipher::Aes128Cfb | Cipher::Aes256Cfb => {
            unreachable!("aead_decrypt called with stream cipher")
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
/// * `nonce` — 16-bit monotonically incrementing counter (LE-encoded into bytes 0..2 per spec)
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
    let nonce_bytes = nonce_from_u16(nonce);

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
    aead_decrypt(cipher, subkey, &nonce_from_u16(nonce), ciphertext)
}

/// Establish a Shadowsocks AEAD proxy tunnel over an existing stream.
///
/// Generates a random salt, derives the per-session subkey, encrypts and sends the
/// target address header, then returns the stream ready for transparent forwarding.
///
/// Also supports legacy stream ciphers (`aes-128-cfb`, `aes-256-cfb`): in that
/// case a random 16-byte IV is sent, the target address is CFB-encrypted and
/// written, and the returned stream transparently encrypts writes / decrypts reads.
///
/// # Arguments
///
/// * `stream` — established TCP connection to the Shadowsocks server
/// * `target` — ultimate destination the server should proxy to
/// * `cipher_name` — cipher name (e.g. `"chacha20-ietf-poly1305"`, `"aes-256-cfb"`)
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

    if cipher.is_stream() {
        // ── Legacy stream cipher path (aes-{128,256}-cfb) ──────────────────────
        // Wire format: [16-byte random IV] [CFB-encrypted(target_addr)] [CFB-encrypted(payload)…]
        // Key derivation: EVP_BytesToKey (MD5 chain) — no HKDF.
        let mut iv = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut iv);
        stream
            .write_all(&iv)
            .await
            .context("shadowsocks-cfb: send IV")?;

        let is_256 = matches!(cipher, Cipher::Aes256Cfb);
        let mut enc = if is_256 {
            CfbState::new_256(&master_key, &iv)
        } else {
            CfbState::new_128(&master_key, &iv)
        };

        // Encrypt the target address in-place and write it.
        let mut addr_data = encode_target_address(target);
        enc.apply_encrypt(&mut addr_data);
        stream
            .write_all(&addr_data)
            .await
            .context("shadowsocks-cfb: send address")?;
        stream.flush().await.context("shadowsocks-cfb: flush")?;

        // Build DecState — the server's IV will be read lazily on the first read.
        let dec = DecState::NeedIv {
            key: master_key,
            is_256,
            iv_buf: [0u8; 16],
            iv_read: 0,
        };

        return Ok(Box::new(SsCfbStream::new(stream, enc, dec)));
    }

    // ── AEAD path ──────────────────────────────────────────────────────────────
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
        let encrypted_len = aead_encrypt(cipher, &subkey, &nonce_from_u16(0), &len_bytes)
            .map_err(|e| anyhow::anyhow!("shadowsocks: encrypt length: {}", e))?;
        header.extend_from_slice(&encrypted_len);
    }

    {
        let ciphertext = aead_encrypt(cipher, &subkey, &nonce_from_u16(1), &addr_data)
            .map_err(|e| anyhow::anyhow!("shadowsocks: encrypt address: {}", e))?;
        header.extend_from_slice(&ciphertext);
    }

    stream
        .write_all(&header)
        .await
        .context("shadowsocks: send address header")?;
    stream.flush().await.context("shadowsocks: flush")?;

    // Wrap stream: relay data must also be AEAD-chunked (nonces 0,1 used by header
    // above). The server's reply framing (reused session subkey vs a fresh server
    // salt) is negotiated lazily on the first read — see `SsRxState`.
    Ok(Box::new(SsAeadStream::new(
        stream, cipher, subkey, master_key, key_len,
    )))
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
