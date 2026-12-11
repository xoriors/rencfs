# mount module

Files: `src/mount.rs` (platform-independent API), `src/mount/linux.rs` (fuse3 implementation, Linux only), `src/mount/dummy.rs` (stub for other platforms)

The whole `mount` module is behind the `mount` Cargo feature (default on); with `default-features = false` neither it nor `fuse3` is compiled.

Adapts `EncryptedFs` to a FUSE mount. Compiled per-platform via `#[cfg(target_os = "linux")]`: Linux gets the real `fuse3` implementation, everything else gets `dummy.rs` (compiles but does not work) so the library still builds cross-platform.

## Public API (`src/mount.rs`)

- `create_mount_point(mountpoint, data_dir, password_provider, cipher, allow_root, allow_other, read_only) -> impl MountPoint`
- `MountPoint::mount()` (async) → `MountHandle`
- `MountHandle`:
  - implements `Future<Output = io::Result<()>>` — await it to block until the fs is unmounted externally
  - `umount()` (async) — unmount programmatically
- `umount(mountpoint)` — shells out to `umount`, escalating: normal → `-f` (force) → `-l` (lazy)

Usage example in `src/lib.rs` rustdoc and `examples/mount.rs`.

## Linux implementation (`src/mount/linux.rs`)

- Implements fuse3's `Filesystem` trait over `EncryptedFs` (struct wraps an `Arc<EncryptedFs>`).
- Attr/entry TTL is 1 second (`TTL` const).
- Maps `FsError` to libc errnos (`ENOENT`, `EACCES`, `EISDIR`, ...).
- Mount options honor `allow_root`, `allow_other` (fuse3 built with the `unprivileged` feature), and `read_only`.
- fuse3 is a Linux-only, optional dependency in `Cargo.toml` (`[target.'cfg(target_os = "linux")'.dependencies]`, enabled by the `mount` feature).

## Flow diagrams

See `docs/uml/mount.md` and the per-operation diagrams (`open_file.md`, `read.md`, `write.md`, etc.) in `docs/uml/`.
