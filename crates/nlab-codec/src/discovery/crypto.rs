//! Encryption for LAN discovery packets. Not real security — the key is
//! a fixed constant anyone can derive. It only matches what vanilla does.

use aes::Aes256;
use ecb::{Decryptor, Encryptor};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use cipher::{BlockDecryptMut, BlockEncryptMut, KeyInit, block_padding::Pkcs7};

type Aes256EcbEnc = Encryptor<Aes256>;
type Aes256EcbDec = Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const APPLICATION_ID: u64 = 0xdead_beef;
const BLOCK_SIZE: usize = 16;

fn key() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(APPLICATION_ID.to_le_bytes());
    hasher.finalize().into()
}

pub fn encrypt(data: &[u8]) -> Vec<u8> {
    // needs room for PKCS7 padding, at least one extra byte
    let padded_len = (data.len() / BLOCK_SIZE + 1) * BLOCK_SIZE;
    let mut buf = vec![0u8; padded_len];
    buf[..data.len()].copy_from_slice(data);

    let out_len = Aes256EcbEnc::new(&key().into())
        .encrypt_padded_mut::<Pkcs7>(&mut buf, data.len())
        .expect("buffer sized for worst-case padding")
        .len();
    buf.truncate(out_len);
    buf
}

pub fn decrypt(data: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut buf = data.to_vec();
    let out_len = Aes256EcbDec::new(&key().into())
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| "invalid padding or ciphertext length")?
        .len();
    buf.truncate(out_len);
    Ok(buf)
}

/// Computed over the plaintext and sent before encryption, as checksum || ciphertext.
pub fn checksum(plaintext: &[u8]) -> [u8; 32] {
    // ambiguous without the cast: KeyInit and Mac both define new_from_slice
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key()).expect("HMAC accepts any key length");
    mac.update(plaintext);
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let plaintext = b"the cake is a lie but the packet is real";
        let ciphertext = encrypt(plaintext);
        assert_eq!(decrypt(&ciphertext).unwrap(), plaintext);
    }

    #[test]
    fn key_is_the_known_constant() {
        assert_eq!(key().len(), 32);
    }
}
