//! Primitivas de TLS sobre as crates RustCrypto: tabela de suítes, derivação de chaves (RFC 8446 seção 7, RFC 5246
//! seção 5 e 6.3) e decifração de um registro. Só decifra: quem observa passivamente nunca cifra.

use aes::{Aes128, Aes256};
use aes_gcm::aead::{Aead as _, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use cbc::cipher::{BlockDecryptMut, KeyIvInit};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384};

/// Tamanho da tag dos AEAD de TLS (GCM e ChaCha20-Poly1305).
pub const TAG_LEN: usize = 16;
/// Parte explícita do nonce no GCM de TLS 1.2 (RFC 5288 seção 3).
const GCM_EXPLICIT_NONCE_LEN: usize = 8;
const AES_BLOCK: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
}

impl Hash {
    pub fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacHash {
    Sha1,
    Sha256,
    Sha384,
}

impl MacHash {
    pub fn len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl AeadKind {
    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }
}

/// Como a suíte protege os registros.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    Aead(AeadKind),
    Cbc { key_len: usize, mac: MacHash },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suite {
    pub id: u16,
    pub protection: Protection,
    /// Hash do PRF (TLS 1.2) ou do HKDF (TLS 1.3).
    pub hash: Hash,
    pub tls13: bool,
}

const fn aead12(id: u16, aead: AeadKind, hash: Hash) -> Suite {
    Suite {
        id,
        protection: Protection::Aead(aead),
        hash,
        tls13: false,
    }
}

const fn cbc(id: u16, key_len: usize, mac: MacHash, hash: Hash) -> Suite {
    Suite {
        id,
        protection: Protection::Cbc { key_len, mac },
        hash,
        tls13: false,
    }
}

const fn aead13(id: u16, aead: AeadKind, hash: Hash) -> Suite {
    Suite {
        id,
        protection: Protection::Aead(aead),
        hash,
        tls13: true,
    }
}

/// Suítes aceitas (RFC 8446 apêndice B.4, RFC 5288, RFC 5289, RFC 7905, RFC 5246 e RFC 3268).
const SUITES: &[Suite] = &[
    aead13(0x1301, AeadKind::Aes128Gcm, Hash::Sha256),
    aead13(0x1302, AeadKind::Aes256Gcm, Hash::Sha384),
    aead13(0x1303, AeadKind::ChaCha20Poly1305, Hash::Sha256),
    // ECDHE_ECDSA, ECDHE_RSA, DHE_RSA, RSA com GCM.
    aead12(0xc02b, AeadKind::Aes128Gcm, Hash::Sha256),
    aead12(0xc02f, AeadKind::Aes128Gcm, Hash::Sha256),
    aead12(0x009e, AeadKind::Aes128Gcm, Hash::Sha256),
    aead12(0x009c, AeadKind::Aes128Gcm, Hash::Sha256),
    aead12(0xc02c, AeadKind::Aes256Gcm, Hash::Sha384),
    aead12(0xc030, AeadKind::Aes256Gcm, Hash::Sha384),
    aead12(0x009f, AeadKind::Aes256Gcm, Hash::Sha384),
    aead12(0x009d, AeadKind::Aes256Gcm, Hash::Sha384),
    // ChaCha20-Poly1305: ECDHE_ECDSA, ECDHE_RSA, DHE_RSA.
    aead12(0xcca9, AeadKind::ChaCha20Poly1305, Hash::Sha256),
    aead12(0xcca8, AeadKind::ChaCha20Poly1305, Hash::Sha256),
    aead12(0xccaa, AeadKind::ChaCha20Poly1305, Hash::Sha256),
    // CBC com HMAC-SHA1: ECDHE_ECDSA, ECDHE_RSA, RSA.
    cbc(0xc009, 16, MacHash::Sha1, Hash::Sha256),
    cbc(0xc013, 16, MacHash::Sha1, Hash::Sha256),
    cbc(0x002f, 16, MacHash::Sha1, Hash::Sha256),
    cbc(0xc00a, 32, MacHash::Sha1, Hash::Sha256),
    cbc(0xc014, 32, MacHash::Sha1, Hash::Sha256),
    cbc(0x0035, 32, MacHash::Sha1, Hash::Sha256),
    // CBC com HMAC-SHA256 e HMAC-SHA384.
    cbc(0xc023, 16, MacHash::Sha256, Hash::Sha256),
    cbc(0xc027, 16, MacHash::Sha256, Hash::Sha256),
    cbc(0x003c, 16, MacHash::Sha256, Hash::Sha256),
    cbc(0x003d, 32, MacHash::Sha256, Hash::Sha256),
    cbc(0xc024, 32, MacHash::Sha384, Hash::Sha384),
    cbc(0xc028, 32, MacHash::Sha384, Hash::Sha384),
];

pub fn suite(id: u16) -> Option<Suite> {
    SUITES.iter().copied().find(|suite| suite.id == id)
}

/// Nome legível quando conhecido, senão o código em hexadecimal.
pub fn suite_name(id: u16) -> String {
    let known = match id {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        0x000a => "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        0x0005 => "TLS_RSA_WITH_RC4_128_SHA",
        0x0004 => "TLS_RSA_WITH_RC4_128_MD5",
        _ => return format!("0x{id:04x}"),
    };
    format!("{known} (0x{id:04x})")
}

/// HMAC com o hash escolhido em tempo de execução.
fn hmac(hash: MacHash, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    fn run<M: Mac + hmac::digest::KeyInit>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        // HMAC aceita chave de qualquer tamanho.
        let mut mac = <M as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
        for part in parts {
            mac.update(part);
        }
        mac.finalize().into_bytes().to_vec()
    }
    match hash {
        MacHash::Sha1 => run::<Hmac<Sha1>>(key, parts),
        MacHash::Sha256 => run::<Hmac<Sha256>>(key, parts),
        MacHash::Sha384 => run::<Hmac<Sha384>>(key, parts),
    }
}

impl From<Hash> for MacHash {
    fn from(hash: Hash) -> Self {
        match hash {
            Hash::Sha256 => Self::Sha256,
            Hash::Sha384 => Self::Sha384,
        }
    }
}

/// PRF de TLS 1.2 (RFC 5246 seção 5): `P_hash(secret, label + seed)` com `len` bytes.
pub fn prf(hash: Hash, secret: &[u8], label: &str, seed: &[u8], len: usize) -> Vec<u8> {
    let mut label_seed = label.as_bytes().to_vec();
    label_seed.extend_from_slice(seed);
    let mac_hash = MacHash::from(hash);
    let mut out = Vec::with_capacity(len + hash.len());
    let mut a = hmac(mac_hash, secret, &[&label_seed]);
    while out.len() < len {
        out.extend(hmac(mac_hash, secret, &[&a, &label_seed]));
        a = hmac(mac_hash, secret, &[&a]);
    }
    out.truncate(len);
    out
}

/// `HKDF-Expand-Label` (RFC 8446 seção 7.1) com contexto vazio.
pub fn expand_label(hash: Hash, secret: &[u8], label: &str, len: usize) -> Option<Vec<u8>> {
    let full = format!("tls13 {label}");
    let mut info = Vec::with_capacity(4 + full.len());
    info.extend_from_slice(&u16::try_from(len).ok()?.to_be_bytes());
    info.push(u8::try_from(full.len()).ok()?);
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    let mut out = vec![0; len];
    match hash {
        Hash::Sha256 => Hkdf::<Sha256>::from_prk(secret).ok()?.expand(&info, &mut out).ok()?,
        Hash::Sha384 => Hkdf::<Sha384>::from_prk(secret).ok()?.expand(&info, &mut out).ok()?,
    }
    Some(out)
}

/// Chave de registro de um sentido: chave, IV (ou sal do nonce) e, em CBC, a chave do MAC.
#[derive(Clone)]
pub struct RecordKey {
    protection: Protection,
    key: Vec<u8>,
    iv: Vec<u8>,
    mac_key: Vec<u8>,
    tls13: bool,
    /// Só TLS 1.2 CBC: o MAC cobre o texto cifrado (RFC 7366).
    encrypt_then_mac: bool,
}

/// Falha ao abrir um registro.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadRecord;

/// Os dois sentidos de uma conexão TLS 1.2: `(cliente, servidor)`.
pub fn tls12_keys(
    suite: Suite,
    master: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    encrypt_then_mac: bool,
) -> (RecordKey, RecordKey) {
    let (key_len, mac_len, iv_len) = match suite.protection {
        Protection::Aead(AeadKind::ChaCha20Poly1305) => (32, 0, 12),
        Protection::Aead(aead) => (aead.key_len(), 0, 4),
        Protection::Cbc { key_len, mac } => (key_len, mac.len(), 0),
    };
    let mut seed = server_random.to_vec();
    seed.extend_from_slice(client_random);
    let block = prf(
        suite.hash,
        master,
        "key expansion",
        &seed,
        2 * (mac_len + key_len + iv_len),
    );
    let mut cursor = 0;
    let mut take = |len: usize| {
        let part = block[cursor..cursor + len].to_vec();
        cursor += len;
        part
    };
    let (client_mac, server_mac) = (take(mac_len), take(mac_len));
    let (client_key, server_key) = (take(key_len), take(key_len));
    let (client_iv, server_iv) = (take(iv_len), take(iv_len));
    let make = |key, iv, mac_key| RecordKey {
        protection: suite.protection,
        key,
        iv,
        mac_key,
        tls13: false,
        encrypt_then_mac,
    };
    (
        make(client_key, client_iv, client_mac),
        make(server_key, server_iv, server_mac),
    )
}

/// Chave e IV de registro a partir de um segredo de tráfego TLS 1.3 (RFC 8446 seção 7.3).
pub fn tls13_key(suite: Suite, secret: &[u8]) -> Option<RecordKey> {
    let Protection::Aead(aead) = suite.protection else {
        return None;
    };
    Some(RecordKey {
        protection: suite.protection,
        key: expand_label(suite.hash, secret, "key", aead.key_len())?,
        iv: expand_label(suite.hash, secret, "iv", 12)?,
        mac_key: Vec::new(),
        tls13: true,
        encrypt_then_mac: false,
    })
}

/// Próximo segredo de tráfego depois de um `KeyUpdate` (RFC 8446 seção 7.2).
pub fn next_traffic_secret(suite: Suite, secret: &[u8]) -> Option<Vec<u8>> {
    expand_label(suite.hash, secret, "traffic upd", suite.hash.len())
}

impl RecordKey {
    /// Abre um registro. `header` é o cabeçalho de 5 bytes do registro; `body` é o fragmento.
    /// Devolve o conteúdo (em TLS 1.3 ainda com o tipo interno e o preenchimento).
    pub fn open(&self, seq: u64, header: &[u8; 5], body: &[u8]) -> Result<Vec<u8>, BadRecord> {
        match self.protection {
            Protection::Aead(aead) if self.tls13 => self.open_tls13(aead, seq, header, body),
            Protection::Aead(aead) => self.open_tls12_aead(aead, seq, header, body),
            Protection::Cbc { key_len, mac } => self.open_cbc(key_len, mac, seq, header, body),
        }
    }

    fn open_tls13(&self, aead: AeadKind, seq: u64, header: &[u8; 5], body: &[u8]) -> Result<Vec<u8>, BadRecord> {
        let nonce = xor_nonce(&self.iv, seq);
        aead_open(aead, &self.key, &nonce, header, body)
    }

    fn open_tls12_aead(&self, aead: AeadKind, seq: u64, header: &[u8; 5], body: &[u8]) -> Result<Vec<u8>, BadRecord> {
        let (nonce, sealed) = if aead == AeadKind::ChaCha20Poly1305 {
            (xor_nonce(&self.iv, seq), body)
        } else {
            if body.len() < GCM_EXPLICIT_NONCE_LEN {
                return Err(BadRecord);
            }
            let mut nonce = self.iv.clone();
            nonce.extend_from_slice(&body[..GCM_EXPLICIT_NONCE_LEN]);
            (nonce, &body[GCM_EXPLICIT_NONCE_LEN..])
        };
        let plain_len = sealed.len().checked_sub(TAG_LEN).ok_or(BadRecord)?;
        let aad = tls12_aad(seq, header[0], &header[1..3], plain_len)?;
        aead_open(aead, &self.key, &nonce, &aad, sealed)
    }

    fn open_cbc(
        &self,
        key_len: usize,
        mac: MacHash,
        seq: u64,
        header: &[u8; 5],
        body: &[u8],
    ) -> Result<Vec<u8>, BadRecord> {
        let mac_len = mac.len();
        let seq = seq.to_be_bytes();
        let version = &header[1..3];
        if self.encrypt_then_mac {
            // RFC 7366: IV || texto cifrado || MAC, com o MAC sobre IV e texto cifrado.
            let covered_len = body.len().checked_sub(mac_len).ok_or(BadRecord)?;
            let (covered, received) = body.split_at(covered_len);
            let len = u16::try_from(covered.len()).map_err(|_| BadRecord)?.to_be_bytes();
            let expected = hmac(mac, &self.mac_key, &[&seq, &header[..1], version, &len, covered]);
            if expected != received {
                return Err(BadRecord);
            }
            let padded = self.cbc_decrypt(key_len, covered)?;
            let plain = strip_padding(&padded).ok_or(BadRecord)?;
            return Ok(plain.to_vec());
        }
        let padded = self.cbc_decrypt(key_len, body)?;
        let unpadded = strip_padding(&padded).ok_or(BadRecord)?;
        let data_len = unpadded.len().checked_sub(mac_len).ok_or(BadRecord)?;
        let (data, received) = unpadded.split_at(data_len);
        let len = u16::try_from(data.len()).map_err(|_| BadRecord)?.to_be_bytes();
        let expected = hmac(mac, &self.mac_key, &[&seq, &header[..1], version, &len, data]);
        if expected != received {
            return Err(BadRecord);
        }
        Ok(data.to_vec())
    }

    /// `iv || texto cifrado` -> texto claro com o preenchimento ainda no fim.
    // `is_multiple_of` exige Rust 1.90 e o MSRV do workspace é 1.88.
    #[allow(clippy::manual_is_multiple_of)]
    fn cbc_decrypt(&self, key_len: usize, iv_and_cipher: &[u8]) -> Result<Vec<u8>, BadRecord> {
        let (iv, cipher) = iv_and_cipher.split_at_checked(AES_BLOCK).ok_or(BadRecord)?;
        if cipher.is_empty() || cipher.len() % AES_BLOCK != 0 {
            return Err(BadRecord);
        }
        let mut buffer = cipher.to_vec();
        let (blocks, _) = buffer.as_chunks_mut::<AES_BLOCK>();
        match key_len {
            16 => {
                let mut decryptor = cbc::Decryptor::<Aes128>::new_from_slices(&self.key, iv).map_err(|_| BadRecord)?;
                blocks
                    .iter_mut()
                    .for_each(|block| decryptor.decrypt_block_mut(block.into()));
            }
            32 => {
                let mut decryptor = cbc::Decryptor::<Aes256>::new_from_slices(&self.key, iv).map_err(|_| BadRecord)?;
                blocks
                    .iter_mut()
                    .for_each(|block| decryptor.decrypt_block_mut(block.into()));
            }
            _ => return Err(BadRecord),
        }
        Ok(buffer)
    }
}

/// Retira o preenchimento de TLS (RFC 5246 seção 6.2.3.2): o último byte diz quantos bytes iguais a ele precedem.
fn strip_padding(data: &[u8]) -> Option<&[u8]> {
    let pad = usize::from(*data.last()?);
    let keep = data.len().checked_sub(pad + 1)?;
    data[keep..]
        .iter()
        .all(|byte| usize::from(*byte) == pad)
        .then_some(&data[..keep])
}

fn tls12_aad(seq: u64, content_type: u8, version: &[u8], plain_len: usize) -> Result<Vec<u8>, BadRecord> {
    let len = u16::try_from(plain_len).map_err(|_| BadRecord)?;
    let mut aad = Vec::with_capacity(13);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.push(content_type);
    aad.extend_from_slice(version);
    aad.extend_from_slice(&len.to_be_bytes());
    Ok(aad)
}

/// Nonce de 12 bytes: o IV com o número de sequência (8 bytes) somado por XOR à direita (RFC 8446 seção 5.3).
fn xor_nonce(iv: &[u8], seq: u64) -> Vec<u8> {
    let mut nonce = iv.to_vec();
    let start = nonce.len() - 8;
    for (byte, seq_byte) in nonce[start..].iter_mut().zip(seq.to_be_bytes()) {
        *byte ^= seq_byte;
    }
    nonce
}

/// Tamanho do nonce do AES-GCM e do ChaCha20-Poly1305 (RFC 8446 seção 5.3).
const AEAD_NONCE_LEN: usize = 12;

fn aead_open(aead: AeadKind, key: &[u8], nonce: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, BadRecord> {
    let payload = Payload { msg: sealed, aad };
    // `into` entra em pânico com tamanho errado; todo AEAD aqui usa nonce de 12 bytes.
    if nonce.len() != AEAD_NONCE_LEN {
        return Err(BadRecord);
    }
    let nonce = nonce.into();
    match aead {
        AeadKind::Aes128Gcm => Aes128Gcm::new_from_slice(key)
            .map_err(|_| BadRecord)?
            .decrypt(nonce, payload),
        AeadKind::Aes256Gcm => Aes256Gcm::new_from_slice(key)
            .map_err(|_| BadRecord)?
            .decrypt(nonce, payload),
        AeadKind::ChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| BadRecord)?
            .decrypt(nonce, payload),
    }
    .map_err(|_| BadRecord)
}

/// SHA-256 de um texto, para o teste do `random` de HelloRetryRequest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
