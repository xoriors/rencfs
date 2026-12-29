# Windows support: implementation research

Status: **research only**. `rencfs` does not mount on Windows today. This note describes the
native implementation path against `main` at commit `60c2327` (crate version `0.14.11`), so the
first implementation PR can be scoped and reviewed before any code is written.

Nothing here has been validated on a Windows host at runtime.

## 1. What works on Windows today

- The crate is built for Windows in CI. `.github/workflows/build_and_tests_reusable.yaml` already
  has `windows-latest` in its matrix and runs `cargo build`, `cargo fmt --check`, `cargo check`,
  `cargo clippy` and `cargo doc`; the test steps are skipped on Windows and benches run only on
  Ubuntu. `docs/claude/mount.md` describes the current state the same way: full functionality on
  Linux only, `dummy.rs` elsewhere so the library still builds cross-platform.
- `src/mount.rs` selects `mod linux` on Linux and `mod dummy` on every other target. On Windows
  `dummy::MountPointImpl::mount` returns `FsError::Other("Dummy implementation")`, and the dummy
  handle future logs a placeholder and resolves to `Ok(())`.
- `src/main.rs` only compiles `mod run` on Linux. On Windows and macOS the binary prints
  `"he he, not yet ready for this platform, but soon my friend, soon :)"` and exits with code 0
  without parsing any arguments, so the CLI is not usable on Windows yet.
- `EncryptedFs`, the crypto layer and the on-disk format are platform independent in layout, but
  the storage code is not Windows-ready yet: it fsyncs parent directories with
  `File::open(parent_dir)?.sync_all()?` (for example in `read_or_create_key` and after file and
  attribute updates). `File::open` on a directory fails on Windows without
  `FILE_FLAG_BACKUP_SEMANTICS`, so even `EncryptedFs::new` on a fresh data directory stops there
  before any mount code is reached (see section 3).
- The mount layer and the CLI entry point are Unix-specific.

## 2. Recommended backend: WinFsp

[WinFsp](https://github.com/winfsp/winfsp) is the closest equivalent to FUSE on Windows. It
provides a kernel driver plus a user-mode DLL (`winfsp-x64.dll`) that calls back into a
user-mode file system. The [winfsp-rs](https://github.com/SnowflakePowered/winfsp-rs) crate
(`winfsp`) provides Rust bindings and is the practical way to host a file system.

Alternatives considered:

| Option | Why not first |
| --- | --- |
| Dokan (`dokan-rust`) | Older FUSE-like driver, smaller ecosystem, extra driver dependency; WinFsp has better Windows semantics coverage. |
| Projected File System (ProjFS) | Read-mostly projection API, not a general read/write file system. |
| Cloud Files API / `windows-rs` | Placeholder and sync APIs, not a mountable POSIX-like file system. |
| SMB or WebDAV loopback | Requires a separate server and loses POSIX-like handle semantics. |
| WSL2 only | Does not give Windows applications access to the mount. |

### Licensing checkpoint

`rencfs` is `MIT OR Apache-2.0`. Two separate licenses matter:

1. **WinFsp itself** (`License.txt` in the WinFsp repo): GPLv3 **with a FLOSS exception**. The
   exception permits linking against the WinFsp DLL and redistributing the unmodified installer
   provided the software:
   - is distributed under a license satisfying the Free Software Definition or the Open Source
     Definition (both MIT and Apache-2.0 qualify);
   - includes the notice `WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos`
     and a link to the WinFsp repository in its user interface and any user-facing documentation;
   - is not linked or distributed with proprietary (non-FLOSS) software.

2. **The Rust bindings crates** on crates.io:
   - `winfsp` `0.13.3+winfsp-2.1` (published 2026-12-14) is `LGPL-3.0-only`; earlier releases
     such as `0.13.2+winfsp-2.1` were `GPL-3.0`.
   - `winfsp-sys` `0.12.2+winfsp-2.1` (published 2026-12-14) is `LGPL-3.0-only`; its earlier
     `0.12.1+winfsp-2.1` release was `GPL-3.0`.

   Either way, adding these crates puts a copyleft dependency in an `MIT OR Apache-2.0` crate,
   which is a maintainer decision, not something a PR should decide silently.

This needs a decision before the first implementation PR:

- **Option A:** depend on `winfsp` as published, add the WinFsp notice and link to the docs/UI,
  and document the LGPL dependency in `Cargo.toml`.
- **Option B:** keep `Cargo.toml` free of copyleft crates and write a small in-repo FFI shim
  (`extern "system"` declarations against the delay-loaded WinFsp DLL). More `unsafe` code to
  own and review, but no third-party copyleft crate.
- **Option C:** a commercial WinFsp license (contact the WinFsp author) if the project wants to
  avoid the FLOSS exception conditions.

This document does not give legal advice; the terms above are quoted from the upstream license
texts and crates.io metadata.

## 3. Proposed code shape

Keep the existing `MountPoint` / `MountHandle` abstraction in `src/mount.rs` unchanged and add
Windows as a third target arm:

```text
src/mount.rs          #[cfg(target_os = "linux")]   mod linux;
                      #[cfg(target_os = "windows")] mod windows;
                      #[cfg(not(any(target_os = "linux", target_os = "windows")))]
                      mod dummy;
src/mount/windows.rs  MountPointImpl, MountHandleInnerImpl, EncryptedFsWinFsp
```

- `MountPointImpl` stores the same fields as `linux::MountPointImpl` (`mountpoint`, `data_dir`,
  `password_provider`, `cipher`, `allow_root`, `allow_other`, `read_only`).
- `EncryptedFsWinFsp` wraps `Arc<EncryptedFs>`, like `EncryptedFsFuse3` in `src/mount/linux.rs`.
  It is built with `EncryptedFs::new(data_dir, password_provider, cipher, read_only)`.
- **Async bridge:** WinFsp callbacks are synchronous and run on WinFsp worker threads, while
  every `EncryptedFs` method is `async`. The mount should own a multi-thread Tokio runtime and
  call `rt.block_on(...)` inside each callback. Do not call `Handle::current().block_on(...)`:
  the CLI drives the mount from inside an existing runtime (`src/run.rs`), so blocking on that
  runtime would panic or starve it. Drop any `std::sync`/`tokio` guard before calling
  `block_on`.
- **Panics must not unwind into WinFsp.** The release profile already sets `panic = "abort"`,
  but debug builds unwind. Callbacks should return NTSTATUS errors on all failure paths and use
  `catch_unwind` where unwinding is possible in non-abort builds.
- **Mount point:** accept a drive letter (`Z:`) or an existing empty directory. Create the
  directory if missing, as `mount_fuse` does on Linux.
- **Unmount:** `MountHandle::umount` should signal the WinFsp host to stop and unmount.
  `mount::umount(&str)` in `src/mount.rs` currently shells out to the Unix `umount` binary
  (`umount`, `umount -f`, `umount -l`) and must be gated to Unix targets; `src/run.rs` calls it
  on error paths and for `--umount-on-start`.
- **CLI:** `src/main.rs` and `src/run.rs` need Windows enablement as a prerequisite (compile
  `run` on Windows, gate the Unix-only unmount paths). Until then, the CLI keeps its current
  placeholder on Windows; the library API is what the mount adapter is tested through.
- **Storage-layer prerequisite:** the mount adapter alone cannot make a vault usable on Windows.
  The storage code fsyncs parent directories via `File::open(parent_dir)?.sync_all()?` (for
  example in `read_or_create_key`, the create/write paths and the attribute update paths). On
  Windows `File::open` on a directory fails without `FILE_FLAG_BACKUP_SEMANTICS`, and flushing a
  directory handle needs a different strategy. The implementation needs a small platform-aware
  helper (for example a `sync_dir(path)` that is a best-effort no-op on Windows, or opens the
  directory with backup semantics where that is supported). This belongs in the first
  implementation PR as a storage-layer change.

## 4. Callback mapping to `EncryptedFs`

`src/mount/linux.rs` already defines what each operation means for this file system. The
Windows adapter should reuse those decisions rather than invent new semantics. WinFsp callback
names below are those of the `winfsp` crate's `FileSystemContext` trait (`winfsp` 0.13).

| WinFsp callback | `EncryptedFs` / helper | Notes |
| --- | --- | --- |
| `get_volume_info` | static values | Linux `statfs` is already a stub (`blocks: 1`, `bsize: 4096`, `namelen: u32::MAX`). |
| `get_security_by_name` | `find_by_name(parent, name)`, `get_attr(ino)` | Resolves a name to an inode and attributes. Names are `SecretString`s; convert UTF-8/UTF-16 carefully. Return a synthetic security descriptor and no reparse tag. |
| `open` | `open(ino, read, write)` for files; context holding `ino` for directories | WinFsp calls `open` for directories as well, and `EncryptedFs::open` rejects directory inodes with `InvalidInodeType`. For a directory, run the access check and return a context that stores `ino` without calling `EncryptedFs::open` (Linux `opendir` returns `fh: 0` and keeps no state). For a file, return the `u64` handle (`fh`) and enforce read-only mode. |
| `close` | `release(fh)` for files; drop the directory context | `EncryptedFs::release` expects a file handle, so the directory branch must not call it. |
| `read` | `read(ino, offset, &mut buf, fh)` | Max transfer 1 MiB, matching Linux `init` (`max_write`). |
| `write` | `write(ino, offset, data, fh)` | Map `FsError::MaxFilesizeExceeded` to `STATUS_FILE_TOO_LARGE`. |
| `flush` | `flush(fh)` | |
| `get_file_info` | `get_attr(ino)` | Map `FileAttr` to `FileInfo` (sizes, timestamps, attributes). |
| `set_basic_info` | `set_attr(SetFileAttr)` | Timestamps: `atime`, `mtime`, `ctime`; `crtime` is present in `FileAttr` but documented macOS-only. Map the read-only attribute to the write permission bit. |
| `set_file_size` | `set_len(ino, size)` | Same as Linux `setattr` with `size`. |
| `set_delete` | mark delete-on-close | WinFsp defers the actual delete until the last handle closes. |
| `cleanup` (with delete) | `remove_file(parent, name)` / `remove_dir(parent, name)` | `FsError::NotEmpty` must map to `STATUS_DIRECTORY_NOT_EMPTY` (Linux maps it to `EISDIR`, which looks like a typo; do not copy it). |
| `create` | `create(parent, name, CreateFileAttr, read, write)` | Reuse the permission/mode logic from `linux::EncryptedFsFuse3::create_nod`. Directories are created with `FileType::Directory`, as in Linux `mkdir`. |
| `overwrite` | `set_len(ino, 0)` on the existing context's inode, keep its handle | WinFsp passes the already-open context. Calling `open(ino, false, true)` again would fail with `FsError::AlreadyOpenForWrite` because a write handle is already open for that inode. Truncate through the existing handle and return success. |
| `rename` | `rename(parent, name, new_parent, new_name)` | `EncryptedFs::rename` already overwrites an existing destination unless it is a non-empty directory. Honour `ReplaceIfExists`: without it, fail with `STATUS_OBJECT_NAME_COLLISION` if the target exists; `FsError::NotEmpty` becomes `STATUS_DIRECTORY_NOT_EMPTY`. |
| `read_directory` | `read_dir(ino)` using the `ino` stored in the directory context | Same offset-is-entry-index behaviour as Linux `readdir` (`DirectoryEntryIterator`). Keep the snapshot stable while the handle is open. Known caveat: `read_dir` and `read_dir_plus` update the directory `atime` via `set_attr`, which returns `FsError::ReadOnly` on a read-only vault, so listing currently fails there (the Linux backend has the same bug). The Windows work must either skip the `atime` write when `read_only` is set in `src/encryptedfs.rs` or document the limitation explicitly. |
| `get_dir_info_by_name` | `find_by_name(parent, name)` | Only needed if Windows asks for a single entry; attributes come from `get_attr` / `read_dir_plus`. |
| `get_security` / `set_security` | synthetic descriptor / unsupported | First milestone: return a fixed descriptor for the mounting user; do not implement ACL editing (`set_security` returns `STATUS_NOT_SUPPORTED`). |
| `get_stream_info`, `get_reparse_point_by_name`, `get_reparse_point`, `set_reparse_point`, `delete_reparse_point`, `get_extended_attributes`, `set_extended_attributes`, `control` | unsupported | Return `STATUS_NOT_SUPPORTED`. Symlinks and hard links are not supported on Linux either (`FileType` only has `Directory` and `RegularFile`). |
| `set_volume_label`, `dispatcher_stopped` | no-op | |

WinFsp has no direct `access` callback: permission checks happen inside `open`, `create` and
`set_basic_info`, using the same `check_access` helper as Linux. That helper's
`get_groups(pid)` reads `/proc/<pid>/status`, which does not exist on Windows; the Windows
adapter should use the single-user model described in section 5 instead of trying to port it.

Error mapping should be a small, unit-tested `FsError -> NTSTATUS` function; keep it next to
the adapter so every callback uses the same table.

## 5. Windows semantics and first-milestone decisions

- **Case sensitivity.** `crypto::hash_file_name` hashes the exact name bytes
  (`hex(blake3(name))`), and `find_by_name` / `exists_by_name` look up `hash/<hash>`. Storage is
  therefore case-sensitive and must stay that way to keep vaults readable across platforms.
  Windows applications expect case-insensitive lookup. A vault created on Linux can hold both
  `Readme.md` and `README.md`, which cannot both be addressed unambiguously on Windows.
  First milestone: look up the exact name first, then a case-insensitive match if it is unique;
  report a collision error if two entries fold to the same name. Never rewrite the stored name.
- **Reserved names.** `CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`, trailing dots or
  spaces, and the characters `<>:"/\|?*` are invalid on Windows. Reject them on create/rename
  with `STATUS_OBJECT_NAME_INVALID`. Vaults created on Linux may contain such names; they are
  listed but cannot be opened or created on Windows. `validate_filename` currently only rejects
  `/` and `\`.
- **Permissions and users.** `FileAttr` stores POSIX `uid`/`gid`/`perm`; on Windows
  `UID` / `GID` in `src/lib.rs` fall back to 0. First milestone: ignore POSIX ownership, map the
  read-only attribute to the write permission bit, return a fixed security descriptor, and warn
  that `--allow-root` / `--allow-other` do not apply. `--read-only` must still be enforced by
  `EncryptedFs` and by rejecting mutating callbacks.
- **Metadata.** Sizes, block counts, `atime`/`mtime`/`ctime` map directly. Creation time can be
  mapped from `crtime` once it is populated on Windows. `rdev`, `flags` and device nodes are not
  applicable. `statfs` stays a stub, as on Linux.
- **Unsupported for milestone 1:** symlinks/reparse points, hard links, byte-range locks, memory
  mapping (`mmap`), sparse files, compression, encryption attributes, alternate data streams,
  extended attributes, named streams, `copy_file_range` acceleration. These return
  `STATUS_NOT_SUPPORTED` and are documented in the user-facing note.
- **Read-only vaults and cross-platform format.** No on-disk format change is needed or wanted.
  A vault created on Linux must mount unchanged on Windows, and vice versa.

## 6. Dependencies and build shape

Pending the licensing decision, the code-first PR would add:

```toml
[target.'cfg(target_os = "windows")'.dependencies]
winfsp = { version = "0.13" }

[target.'cfg(target_os = "windows")'.build-dependencies]
winfsp = "0.13"
```

- `winfsp-rs` requires delay-loading: a `build.rs` must call
  `winfsp::build::winfsp_link_delayload()`. Delay-loading keeps the binary runnable on machines
  without WinFsp installed, so non-mount code paths are not blocked by a missing DLL.
- By default `winfsp-rs` builds against an included import library; the `system` feature builds
  against the installed WinFsp libraries instead.
- `fuse3` stays Linux-only; `libc` is already an unconditional dependency and is left as-is.
  No new dependency is needed on Linux or macOS.
- The crate requires nightly Rust (`#![feature(test)]`, `error_generic_member_access`,
  `seek_stream_len` in `src/lib.rs`), independent of this change.
- Release builds use `panic = "abort"` and `-Dwarnings`; new Windows-only code must be
  warning-free on the Windows target as well as on Linux.

## 7. CI plan

- The existing Windows job already type-checks the crate. Once the adapter exists, add
  `choco install winfsp -y` to the Windows job and run the platform-independent unit tests plus
  the new Windows-specific unit tests (error mapping, name normalisation, mount-point
  validation).
- Runtime mount tests need a Windows runner with WinFsp installed and a driver that can load in
  CI; keep them as a manual checklist until that is proven reliable, then promote to a separate
  job.
- Keep the Linux test and bench steps unchanged.

## 8. Manual smoke test (after the adapter exists)

On a Windows 10/11 x64 host with WinFsp 2.x installed and a nightly Rust toolchain:

1. `cargo build --release` in the repository root and confirm no warnings.
2. Create an empty data directory and a mount point (for example `Z:`).
3. Start `rencfs mount --mount-point Z: --data-dir C:\temp\rencfs-data` (or the library example
   from `src/lib.rs`) and enter a password.
4. In Explorer and in PowerShell: create, write, read, seek, truncate and rename files;
   create and remove directories; delete files; list directories with many entries.
5. Check that ciphertext, not plaintext, is present in the data directory.
6. Unmount cleanly and remount; confirm the files are still there.
7. Mount with `--read-only` and confirm writes fail and directories can still be listed (see
   the `read_dir` caveat in section 4).
8. Create a vault on Linux with the same data format and mount it on Windows; confirm the same
   entries are visible.
9. Confirm that removing WinFsp from the machine still lets `rencfs --version` and
   non-mount code paths run (delay-load check).

## 9. Acceptance criteria for the first implementation PR

- `cargo build`, `cargo clippy` and `cargo doc` pass on both `windows-latest` and
  `ubuntu-latest`, with no new warnings.
- Linux behavior and the on-disk format are unchanged; existing Linux tests pass.
- The Windows mount is compiled behind `cfg(target_os = "windows")`; the Linux and dummy
  backends are untouched.
- Manual smoke test above has been executed on a real Windows host with WinFsp installed, and
  the PR states the Windows version, WinFsp version and what was not tested.
- Unsupported operations return `STATUS_NOT_SUPPORTED` rather than panicking or silently
  succeeding.
- The licensing choice from section 2 has been confirmed by a maintainer, and any required
  WinFsp notice and repository link are included in both the user interface and the user-facing
  documentation.
- `src/mount.rs`, `README.md` and this note are updated to reflect the real state: no claim of
  support for features that are not implemented.

## 10. Open questions for maintainers

1. Which licensing option is acceptable: `winfsp` / `winfsp-sys` (LGPL-3.0-only), an in-repo
   FFI shim, or a commercial WinFsp license?
2. What should happen when a vault contains names that collide case-insensitively on Windows:
   error on lookup, hide one entry, or expose both with exact-name matching only?
3. Is the first implementation PR expected to enable the CLI on Windows as well, or only the
   library mount API?
4. Which Windows versions and architectures are in scope for the first milestone (x64 only)?
5. Should `--allow-root` and `--allow-other` warn or fail on Windows?
6. How should directory fsyncs behave on Windows: best-effort no-op, open the directory with
   `FILE_FLAG_BACKUP_SEMANTICS` and flush, or something else?

## References

- WinFsp: <https://github.com/winfsp/winfsp> and its `License.txt` (GPLv3 + FLOSS exception)
- `winfsp` crate: <https://crates.io/crates/winfsp> and <https://github.com/SnowflakePowered/winfsp-rs>
- Related code: `src/mount.rs`, `src/mount/linux.rs`, `src/mount/dummy.rs`, `src/encryptedfs.rs`,
  `src/crypto.rs`, `src/main.rs`, `src/run.rs`
