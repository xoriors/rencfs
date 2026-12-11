//! Round trips of the crypto and stream modules on `wasm32-unknown-unknown`.
//!
//! Run in Node with:
//! `cargo test --target wasm32-unknown-unknown --no-default-features --test wasm_roundtrip`
#![cfg(target_arch = "wasm32")]

use std::io::{Cursor, Read, Seek, SeekFrom, Write};

use rencfs::crypto::write::CryptoWrite;
use rencfs::crypto::{self, Cipher};
use shush_rs::{ExposeSecret, SecretString, SecretVec};
use wasm_bindgen_test::wasm_bindgen_test;

// More than two 256 KB blocks, and not a multiple of the block size.
const LEN: usize = 600 * 1024 + 123;

fn key(cipher: Cipher) -> SecretVec<u8> {
    let mut key = vec![0_u8; cipher.key_len()];
    rand_core::RngCore::fill_bytes(&mut crypto::create_rng(), &mut key);
    SecretVec::new(Box::new(key))
}

fn data() -> Vec<u8> {
    (0..LEN).map(|i| (i % 251) as u8).collect()
}

fn encrypt_stream(plain: &[u8], cipher: Cipher, key: &SecretVec<u8>) -> Vec<u8> {
    let mut writer = crypto::create_write(Cursor::new(vec![]), cipher, key);
    writer.write_all(plain).unwrap();
    writer.finish().unwrap().into_inner()
}

fn round_trip(cipher: Cipher) {
    let key = key(cipher);
    let plain = data();
    let encrypted = encrypt_stream(&plain, cipher, &key);
    assert_ne!(&encrypted[..plain.len()], &plain[..]);

    let mut reader = crypto::create_read(Cursor::new(encrypted), cipher, &key);
    let mut out = vec![];
    reader.read_to_end(&mut out).unwrap();
    assert_eq!(out, plain);
}

#[wasm_bindgen_test]
fn stream_round_trip_chacha20_poly1305() {
    round_trip(Cipher::ChaCha20Poly1305);
}

#[wasm_bindgen_test]
fn stream_round_trip_aes_256_gcm() {
    round_trip(Cipher::Aes256Gcm);
}

#[wasm_bindgen_test]
fn wrong_key_fails() {
    for cipher in [Cipher::ChaCha20Poly1305, Cipher::Aes256Gcm] {
        let plain = data();
        let encrypted = encrypt_stream(&plain, cipher, &key(cipher));
        let mut reader = crypto::create_read(Cursor::new(encrypted), cipher, &key(cipher));
        let mut out = vec![];
        assert!(reader.read_to_end(&mut out).is_err());
    }
}

#[wasm_bindgen_test]
fn seek_and_read_in_the_middle() {
    for cipher in [Cipher::ChaCha20Poly1305, Cipher::Aes256Gcm] {
        let key = key(cipher);
        let plain = data();
        let encrypted = encrypt_stream(&plain, cipher, &key);
        let mut reader = crypto::create_read_seek(Cursor::new(encrypted), cipher, &key);

        // BLOCK_SIZE (256 KB, crate-private): start 10 bytes before the end of
        // the first block and read across the second into the third
        let pos = 256 * 1024 - 10;
        reader.seek(SeekFrom::Start(pos as u64)).unwrap();
        let mut buf = vec![0_u8; 300 * 1024];
        reader.read_exact(&mut buf).unwrap();
        assert_eq!(buf, &plain[pos..pos + buf.len()]);

        // and back to the start
        reader.seek(SeekFrom::Start(0)).unwrap();
        let mut buf = vec![0_u8; 1000];
        reader.read_exact(&mut buf).unwrap();
        assert_eq!(buf, &plain[..1000]);
    }
}

#[wasm_bindgen_test]
fn string_encrypt_decrypt() {
    let cipher = Cipher::ChaCha20Poly1305;
    let key = key(cipher);
    let secret = SecretString::new(Box::new("a note title".to_owned()));
    let encrypted = crypto::encrypt(&secret, cipher, &key).unwrap();
    let decrypted = crypto::decrypt(&encrypted, cipher, &key).unwrap();
    assert_eq!(*decrypted.expose_secret(), "a note title");
}

#[wasm_bindgen_test]
fn derive_key_and_hash() {
    let cipher = Cipher::ChaCha20Poly1305;
    let password = SecretString::new(Box::new("password".to_owned()));
    let salt = [7_u8; 32];
    let a = crypto::derive_key(&password, cipher, &salt).unwrap();
    let b = crypto::derive_key(&password, cipher, &salt).unwrap();
    assert_eq!(a.expose_secret().len(), cipher.key_len());
    assert_eq!(*a.expose_secret(), *b.expose_secret());
    let c = crypto::derive_key(&password, cipher, &[8_u8; 32]).unwrap();
    assert_ne!(*a.expose_secret(), *c.expose_secret());

    assert_eq!(crypto::hash(b"abc"), crypto::hash(b"abc"));
    assert_ne!(crypto::hash(b"abc"), crypto::hash(b"abd"));
}

#[wasm_bindgen_test]
fn max_plaintext_len_fits_on_32_bit() {
    assert_eq!(
        Cipher::ChaCha20Poly1305.max_plaintext_len(),
        274_877_906_880
    );
    assert_eq!(Cipher::Aes256Gcm.max_plaintext_len(), 68_719_476_704);
}
