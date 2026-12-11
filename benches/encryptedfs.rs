use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use rand::Rng;
use rencfs::crypto::Cipher;
use rencfs::encryptedfs::{
    CreateFileAttr, DirectoryEntry, DirectoryEntryPlus, EncryptedFs, FileType, PasswordProvider,
};
use shush_rs::SecretString;
use tokio::runtime::Runtime;

/// Inode of the root directory.
const ROOT_INODE: u64 = 1;

struct BenchPassword;
impl PasswordProvider for BenchPassword {
    fn get_password(&self) -> Option<SecretString> {
        Some(SecretString::from_str("password").unwrap())
    }
}

const fn file_attr() -> CreateFileAttr {
    CreateFileAttr {
        kind: FileType::RegularFile,
        perm: 0,
        uid: 0,
        gid: 0,
        rdev: 0,
        flags: 0,
    }
}

fn name(i: usize) -> SecretString {
    SecretString::from_str(&format!("test-file-{i}")).unwrap()
}

/// A fresh file system in a temporary directory, kept alive with its runtime.
struct Setup {
    rt: Runtime,
    fs: Arc<EncryptedFs>,
    _dir: tempfile::TempDir,
}

fn setup(files: usize) -> Setup {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let fs = rt.block_on(async {
        let fs = EncryptedFs::new(
            Path::new(dir.path()).to_path_buf(),
            Box::new(BenchPassword),
            Cipher::ChaCha20Poly1305,
            false,
        )
        .await
        .unwrap();
        for i in 0..files {
            fs.create(ROOT_INODE, &name(i), file_attr(), false, false)
                .await
                .unwrap();
        }
        fs
    });
    Setup { rt, fs, _dir: dir }
}

fn bench_create(c: &mut Criterion) {
    let s = setup(0);
    let mut i = 0;
    c.bench_function("bench_create", |b| {
        b.iter(|| {
            i += 1;
            black_box(
                s.rt.block_on(s.fs.create(ROOT_INODE, &name(i), file_attr(), false, false))
                    .unwrap(),
            )
        });
    });
}

fn bench_exists_by_name(c: &mut Criterion) {
    let s = setup(100);
    let mut rnd = rand::thread_rng();
    c.bench_function("bench_exists_by_name", |b| {
        b.iter(|| {
            black_box(
                s.fs.exists_by_name(ROOT_INODE, &name(rnd.gen_range(1..100)))
                    .unwrap(),
            )
        });
    });
}

fn bench_find_by_name(c: &mut Criterion) {
    let s = setup(100);
    let mut rnd = rand::thread_rng();
    c.bench_function("bench_find_by_name", |b| {
        b.iter(|| {
            s.rt.block_on(async {
                let _ = s.fs.get_attr(ROOT_INODE).await.unwrap();
                black_box(
                    s.fs.find_by_name(ROOT_INODE, &name(rnd.gen_range(1..100)))
                        .await
                        .unwrap(),
                )
            })
        });
    });
}

fn bench_read_dir(c: &mut Criterion) {
    let s = setup(100);
    c.bench_function("bench_read_dir", |b| {
        b.iter(|| {
            s.rt.block_on(async {
                let iter = s.fs.read_dir(ROOT_INODE).await.unwrap();
                let vec: Vec<DirectoryEntry> = iter.map(|e| e.unwrap()).collect();
                black_box(vec)
            })
        });
    });
}

fn bench_read_dir_plus(c: &mut Criterion) {
    let s = setup(100);
    c.bench_function("bench_read_dir_plus", |b| {
        b.iter(|| {
            s.rt.block_on(async {
                let iter = s.fs.read_dir_plus(ROOT_INODE).await.unwrap();
                let vec: Vec<DirectoryEntryPlus> = iter.map(|e| e.unwrap()).collect();
                black_box(vec)
            })
        });
    });
}

criterion_group!(
    benches,
    bench_create,
    bench_exists_by_name,
    bench_find_by_name,
    bench_read_dir,
    bench_read_dir_plus
);
criterion_main!(benches);
