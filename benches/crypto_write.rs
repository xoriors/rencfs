use criterion::{black_box, criterion_group, criterion_main, Criterion};
use rand::RngCore;
use rencfs::crypto;
use rencfs::crypto::write::CryptoWrite;
use rencfs::crypto::Cipher;
use rencfs::stream_util::RandomReader;
use shush_rs::SecretVec;
use std::io;

fn random_key(cipher: Cipher) -> SecretVec<u8> {
    let mut key: Vec<u8> = vec![0; cipher.key_len()];
    rand::thread_rng().fill_bytes(&mut key);
    SecretVec::from(key)
}

fn bench_file(c: &mut Criterion, name: &str, cipher: Cipher, len: usize) {
    let key = random_key(cipher);
    let rnd_reader = RandomReader::new(len);
    c.bench_function(name, |b| {
        b.iter(|| {
            let mut reader = rnd_reader.clone();
            let mut writer = crypto::create_write(tempfile::tempfile().unwrap(), cipher, &key);
            io::copy(&mut reader, &mut writer).unwrap();
            black_box(writer.finish().unwrap())
        });
    });
}

fn bench_mem(c: &mut Criterion, name: &str, cipher: Cipher, len: usize) {
    let key = random_key(cipher);
    let rnd_reader = RandomReader::new(len);
    c.bench_function(name, |b| {
        b.iter(|| {
            let mut reader = rnd_reader.clone();
            let mut writer = crypto::create_write(io::Cursor::new(vec![]), cipher, &key);
            io::copy(&mut reader, &mut writer).unwrap();
            black_box(writer.finish().unwrap())
        });
    });
}

fn bench_writer_10mb_chacha20poly1305_file(c: &mut Criterion) {
    bench_file(
        c,
        "bench_writer_10mb_chacha20poly1305_file",
        Cipher::ChaCha20Poly1305,
        10 * 1024 * 1024,
    );
}

fn bench_writer_1mb_aes256gcm_file(c: &mut Criterion) {
    bench_file(
        c,
        "bench_writer_1mb_aes256gcm_file",
        Cipher::Aes256Gcm,
        1024 * 1024,
    );
}

fn bench_writer_1mb_chacha20poly1305_mem(c: &mut Criterion) {
    bench_mem(
        c,
        "bench_writer_1mb_chacha20poly1305_mem",
        Cipher::ChaCha20Poly1305,
        1024 * 1024,
    );
}

fn bench_writer_1mb_aes256gcm_mem(c: &mut Criterion) {
    bench_mem(
        c,
        "bench_writer_1mb_aes256gcm_mem",
        Cipher::Aes256Gcm,
        1024 * 1024,
    );
}

criterion_group!(
    benches,
    bench_writer_10mb_chacha20poly1305_file,
    bench_writer_1mb_aes256gcm_file,
    bench_writer_1mb_chacha20poly1305_mem,
    bench_writer_1mb_aes256gcm_mem
);
criterion_main!(benches);
