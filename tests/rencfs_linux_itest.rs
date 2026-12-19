#![cfg(target_os = "linux")]
mod linux_mount_setup;
use linux_mount_setup::{is_mounted, TestGuard, DATA_PATH, MOUNT_PATH};
use serial_test::serial;
use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::MetadataExt,
    path::Path,
};

#[test]
#[serial]
fn it_mount() {
    let _guard = TestGuard::setup();
    let exists = fs::exists(Path::new(MOUNT_PATH))
        .unwrap_or_else(|err| panic!("cannot check {MOUNT_PATH}: {err}"));
    assert!(exists, "mount point {MOUNT_PATH} does not exist");
    assert!(is_mounted(), "nothing is mounted on {MOUNT_PATH}");
}

#[test]
#[serial]
fn it_create_and_write_file() {
    let _guard = TestGuard::setup();
    let test_file = format!("{MOUNT_PATH}/demo.txt");
    let path = Path::new(&test_file);
    {
        let mut file = File::create_new(path).expect("failed to create file");
        file.write_all(b"test").expect("failed to write to file");

        let metadata = fs::metadata(path).expect("failed to retrieve metadata");
        assert!(metadata.is_file());
        // size as seen through the mount
        assert_eq!(metadata.size(), 4);
        // the encrypted inode must exist in the data dir
        let inode_path = format!("{DATA_PATH}/inodes/{}", metadata.ino());
        assert!(
            fs::exists(Path::new(&inode_path)).unwrap(),
            "inode file not found at {inode_path}"
        );
    }
    fs::remove_file(path).expect("failed to delete file");
}

#[test]
#[serial]
fn it_create_and_rename_file() {
    let _guard = TestGuard::setup();
    let test_file1 = format!("{MOUNT_PATH}/demo1.txt");
    let test_file2 = format!("{MOUNT_PATH}/demo2.txt");
    let path1 = Path::new(&test_file1);
    let path2 = Path::new(&test_file2);

    let mut file1 = File::create_new(path1).expect("failed to create file");
    file1
        .write_all(b"test content")
        .expect("failed to write to file");
    drop(file1);

    fs::rename(path1, path2).expect("failed to rename file");
    assert!(
        !path1.exists(),
        "original file should not exist after rename"
    );
    assert!(path2.exists(), "renamed file should exist after rename");

    // warning! remove does not guarantee immediate removal so this leaks inodes
    fs::remove_file(path2).expect("failed to remove file");
}

#[test]
#[serial]
fn it_create_write_rename_read_delete() {
    const WRITTEN_TEXT: &str = "the quick brown fox jumps over the lazy dog";
    const APPENDED_TEXT: &str = ", then the bear wakes up";
    let _guard = TestGuard::setup();
    let test_folder = format!("{MOUNT_PATH}/random");
    let test_file1 = format!("{MOUNT_PATH}/random/initial.txt");
    let test_file1_renamed = format!("{MOUNT_PATH}/random/renamed.txt");
    let test_file2 = format!("{MOUNT_PATH}/random/another.txt");
    let tf_path = Path::new(&test_folder);
    let f1_path = Path::new(&test_file1);
    let f1_renamed_path = Path::new(&test_file1_renamed);
    let f2_path = Path::new(&test_file2);

    fs::create_dir(tf_path).expect("failed to create directory");

    let mut file1 = File::create_new(f1_path).expect("failed to create file");
    file1
        .write_all(WRITTEN_TEXT.as_bytes())
        .expect("failed to write to file");
    // rename while the file is still open
    fs::rename(f1_path, f1_renamed_path).expect("failed to rename file");
    assert!(!f1_path.exists(), "old name should be gone after rename");

    // the open handle must keep working after the rename
    file1
        .write_all(APPENDED_TEXT.as_bytes())
        .expect("failed to write through the handle after rename");
    // closing the file flushes it
    drop(file1);

    let _file2 = File::create_new(f2_path).expect("failed to create second file");

    // the content must survive the rename
    let content = fs::read_to_string(f1_renamed_path).expect("failed to read renamed file");
    assert_eq!(
        content,
        format!("{WRITTEN_TEXT}{APPENDED_TEXT}"),
        "file content mismatch"
    );

    // only the files this test created are left in its directory, no temp or stale entries
    let mut entries: Vec<String> = fs::read_dir(tf_path)
        .expect("failed to list directory")
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    entries.sort();
    assert_eq!(entries, ["another.txt", "renamed.txt"]);

    fs::remove_dir_all(tf_path).expect("failed to remove directory");
}

#[test]
#[serial]
fn it_create_empty_dir_check_attr() {
    let _guard = TestGuard::setup();
    let test_folder = format!("{MOUNT_PATH}/chk_attr");
    let tfd_path = Path::new(&test_folder);

    fs::create_dir(tfd_path).expect("failed to create directory");

    let metadata = fs::metadata(tfd_path).expect("failed to read metadata");
    assert!(metadata.is_dir());
    assert_eq!(metadata.size(), 0);
    assert_ne!(metadata.uid(), 0); // we don't create it as root
    let inode_path = format!("{DATA_PATH}/inodes/{}", metadata.ino());
    assert!(
        fs::exists(Path::new(&inode_path)).unwrap(),
        "inode file not found at {inode_path}"
    );

    fs::remove_dir_all(tfd_path).expect("failed to delete directory");
}

#[test]
#[serial]
fn it_copy_file_larger_than_one_block() {
    let _guard = TestGuard::setup();
    let src = format!("{MOUNT_PATH}/big_src.bin");
    let dest = format!("{MOUNT_PATH}/big_dest.bin");
    // larger than one 256 KB block; 251 is prime so no two blocks have the same content
    let data: Vec<u8> = (0..251_u8).cycle().take(700 * 1024 + 13).collect();
    fs::write(&src, &data).expect("failed to write source file");

    // std::fs::copy uses copy_file_range on Linux
    let copied = fs::copy(&src, &dest).expect("failed to copy file");
    assert_eq!(copied, data.len() as u64);
    let back = fs::read(&dest).expect("failed to read copy");
    assert_eq!(back.len(), data.len(), "copy has the wrong size");
    assert!(back == data, "copy has the wrong content");

    fs::remove_file(&src).expect("failed to delete source file");
    fs::remove_file(&dest).expect("failed to delete copy");
}
