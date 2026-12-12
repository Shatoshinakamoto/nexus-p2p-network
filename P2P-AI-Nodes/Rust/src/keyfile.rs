//! Identity key file: load or create the node's Ed25519 seed, owner-only (NODE-SPEC section 2.1).
//!
//! Purpose: the seed in `identity_key_file` is the node's signing secret (its peer id). This module is the only code
//! that reads or writes it, so the Rust node handles the file exactly like the Go, Python, TypeScript and C++ nodes.
//!
//! Inputs / trust boundaries: a path from the operator's config and whatever is at that path on disk. Another local
//! account, or an older version of the node, may have created or changed the file, so its type, size, content and
//! permissions are all checked. Output: the 32-byte seed.
//!
//! Security controls:
//! - Create: POSIX `O_CREAT|O_EXCL|O_NOFOLLOW` mode 0600; Windows `CreateFileW(CREATE_NEW)` with the protected
//!   owner-only DACL `D:P(A;;FA;;;<user SID>)(A;;FA;;;SY)` applied atomically at creation. Nothing at the path,
//!   including a planted or dangling link, is opened or followed (CWE-59, CWE-367, CWE-732; NIST SP 800-57).
//! - Load: one handle for the checks and the read (CWE-367); regular files only; Windows refuses reparse points
//!   (`FILE_FLAG_OPEN_REPARSE_POINT`); at most 256 bytes; exactly 64 hex characters (CWE-20).
//! - Permissions: an unsafe file this account owns is tightened with a warning; one owned by anyone else is refused
//!   (deny by default; CWE-732, CWE-522; NIST SP 800-53 AC-6).
//! - The seed comes from the OS CSPRNG (`rand::rngs::OsRng`, CWE-330); the file is synced before use; buffers that
//!   held the seed or its text are zeroed (CWE-226).
//!
//! Dependencies: `libc` on Unix (already in the build through `ring` and `getrandom`) for `O_NONBLOCK`,
//! `O_NOFOLLOW` and `geteuid`, whose values differ between platforms; on Windows the `kernel32` and `advapi32` calls
//! are declared directly (like `mem.rs` and `lifecycle.rs`), so no Windows binding crate is needed.
use std::io::Read;
use std::path::Path;

/// Largest key file accepted (64 hex characters plus room for whitespace).
pub const MAX_BYTES: usize = 256;

/// Zeroes a buffer that held the seed or its text (volatile writes, so the compiler keeps them).
pub fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        // SAFETY: x is a valid, aligned, exclusive reference.
        unsafe { std::ptr::write_volatile(x, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn err(msg: &str) -> String {
    format!("identity key file {msg}")
}

/// The seed from the file's bytes: exactly 64 hex characters, then optional whitespace.
/// SECURITY: strict allow-list (CWE-20); the error never echoes the content.
pub fn parse_seed(data: &[u8]) -> Result<[u8; 32], String> {
    let mut n = data.len();
    while n > 0 && matches!(data[n - 1], b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c) {
        n -= 1;
    }
    let mut seed = [0u8; 32];
    if n != 64 || hex::decode_to_slice(&data[..n], &mut seed).is_err() {
        wipe(&mut seed);
        return Err(err("must hold 64 hex characters"));
    }
    Ok(seed)
}

/// A fresh seed from the OS CSPRNG and its file text (64 hex characters and a newline).
fn new_seed_text() -> ([u8; 32], [u8; 65]) {
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    let mut text = [0u8; 65];
    hex::encode_to_slice(seed, &mut text[..64]).expect("64 bytes of room");
    text[64] = b'\n';
    (seed, text)
}

fn warn(path: &Path, what: &str) {
    // The path is the operator's own config value, not network input.
    crate::elog!(
        "warning: identity key file {} was {what}. If other users could read it, rotate the key (this changes the \
         node's peer id).",
        path.display()
    );
}

/// Reads at most MAX_BYTES + 1 bytes and parses them.
fn read_seed(f: &mut std::fs::File) -> Result<[u8; 32], String> {
    let mut buf = [0u8; MAX_BYTES + 1];
    let mut n = 0;
    let res = loop {
        match f.read(&mut buf[n..]) {
            Ok(0) => break Ok(()),
            Ok(k) => {
                n += k;
                if n == buf.len() {
                    break Ok(());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break Err(err("cannot be read")),
        }
    };
    let out = res.and_then(|_| {
        if n > MAX_BYTES {
            Err(err("is too large"))
        } else {
            parse_seed(&buf[..n])
        }
    });
    wipe(&mut buf);
    out
}

/// Loads the seed from `path`, or creates a new owner-only key file there when nothing is at the path.
pub fn load_or_create_seed(path: &Path) -> Result<[u8; 32], String> {
    imp::load_or_create_seed(path)
}

#[cfg(unix)]
mod imp {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    pub fn load_or_create_seed(path: &Path) -> Result<[u8; 32], String> {
        // SECURITY: open first and check the opened file with fstat, so the checked file is the read file
        // (CWE-367). O_NONBLOCK keeps a FIFO at the path from blocking before the regular-file check.
        let mut f = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return create(path),
            Err(_) => return Err(err("cannot be opened")),
        };
        let st = f.metadata().map_err(|_| err("is not a regular file"))?;
        if !st.file_type().is_file() {
            return Err(err("is not a regular file"));
        }
        if st.mode() & 0o077 != 0 {
            // Older versions created the file with the default mode (often 0644) and chmodded it afterwards. Tighten
            // a file this user owns, so upgrades keep working, and say so; refuse one owned by someone else.
            // SAFETY: geteuid has no preconditions and can't fail.
            if st.uid() != unsafe { libc::geteuid() } {
                return Err(err(
                    "is accessible by group or others and owned by another user (chmod 600 it)",
                ));
            }
            f.set_permissions(std::fs::Permissions::from_mode(0o600)) // fchmod on the open file
                .map_err(|_| err("permissions can't be restricted (chmod 600 it)"))?;
            warn(
                path,
                "accessible by group or others; permissions set to 0600",
            );
        }
        if st.len() > MAX_BYTES as u64 {
            return Err(err("is too large"));
        }
        read_seed(&mut f)
    }

    /// SECURITY: O_EXCL never opens or overwrites anything at the path and O_NOFOLLOW refuses a symlink, even a
    /// dangling one (CWE-59); mode 0600 is applied at creation (the umask can only remove bits); synced before use
    /// and removed again if writing fails.
    fn create(path: &Path) -> Result<[u8; 32], String> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| err("cannot be created"))?;
        let (mut seed, mut text) = new_seed_text();
        let res = f.write_all(&text).and_then(|_| f.sync_all());
        wipe(&mut text);
        drop(f);
        if res.is_err() {
            wipe(&mut seed);
            let _ = std::fs::remove_file(path);
            return Err(err("cannot be written"));
        }
        Ok(seed)
    }
}

#[cfg(windows)]
mod imp {
    //! The same calls and rules as P2P-AI-Nodes/CPP/src/crypto.cpp.
    use super::*;
    use std::ffi::c_void;
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};

    type Handle = *mut c_void;
    const INVALID_HANDLE: Handle = -1isize as Handle;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const FILE_SHARE_READ: u32 = 1;
    const CREATE_NEW: u32 = 1;
    const OPEN_EXISTING: u32 = 3;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
    const FILE_TYPE_DISK: u32 = 1;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const SE_FILE_OBJECT: i32 = 1;
    const OWNER_INFO: u32 = 0x1;
    const DACL_INFO: u32 = 0x4;
    const PROTECTED_DACL_INFO: u32 = 0x8000_0000;
    const TOKEN_QUERY: u32 = 0x8;
    const TOKEN_USER_CLASS: i32 = 1;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const WIN_LOCAL_SYSTEM_SID: i32 = 22;
    const WIN_BUILTIN_ADMINISTRATORS_SID: i32 = 26;
    const ACL_SIZE_INFORMATION_CLASS: i32 = 2;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        sd: *mut c_void,
        inherit: i32,
    }
    #[repr(C)]
    #[derive(Default)]
    pub(crate) struct AclSizeInformation {
        pub(crate) ace_count: u32,
        bytes_in_use: u32,
        bytes_free: u32,
    }
    #[repr(C)]
    pub(crate) struct AceHeader {
        pub(crate) ace_type: u8,
        flags: u8,
        size: u16,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            sa: *const SecurityAttributes,
            disp: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn GetFileType(h: Handle) -> u32;
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(h: Handle) -> i32;
        fn DeleteFileW(name: *const u16) -> i32;
        pub(crate) fn LocalFree(p: *mut c_void) -> *mut c_void;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(p: Handle, access: u32, tok: *mut Handle) -> i32;
        fn GetTokenInformation(
            tok: Handle,
            class: i32,
            buf: *mut c_void,
            len: u32,
            ret: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, out: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            rev: u32,
            sd: *mut *mut c_void,
            len: *mut u32,
        ) -> i32;
        fn GetSecurityInfo(
            h: Handle,
            kind: i32,
            info: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            sd: *mut *mut c_void,
        ) -> u32;
        fn SetSecurityInfo(
            h: Handle,
            kind: i32,
            info: u32,
            owner: *mut c_void,
            group: *mut c_void,
            dacl: *mut c_void,
            sacl: *mut c_void,
        ) -> u32;
        fn GetSecurityDescriptorDacl(
            sd: *mut c_void,
            present: *mut i32,
            dacl: *mut *mut c_void,
            defaulted: *mut i32,
        ) -> i32;
        pub(crate) fn GetAclInformation(
            acl: *mut c_void,
            info: *mut c_void,
            len: u32,
            class: i32,
        ) -> i32;
        pub(crate) fn GetAce(acl: *mut c_void, i: u32, ace: *mut *mut c_void) -> i32;
        fn EqualSid(a: *mut c_void, b: *mut c_void) -> i32;
        pub(crate) fn IsWellKnownSid(sid: *mut c_void, kind: i32) -> i32;
    }

    /// Frees LocalAlloc memory returned by the security APIs when it goes out of scope.
    struct Local(*mut c_void);
    impl Drop for Local {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the pointer came from an API that documents LocalFree as its release function.
                unsafe { LocalFree(self.0) };
            }
        }
    }

    pub(crate) fn wide(p: &Path) -> Result<Vec<u16>, String> {
        let w: Vec<u16> = p
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        if w[..w.len() - 1].contains(&0) {
            return Err(err("path is not valid"));
        }
        Ok(w)
    }

    /// The token user of this process; `sid` points into `buf`, which lives as long as this value.
    struct User {
        buf: Vec<u64>,
    }
    impl User {
        fn current() -> Result<User, String> {
            let mut tok: Handle = std::ptr::null_mut();
            // SAFETY: valid out-pointer; the pseudo-handle from GetCurrentProcess needs no closing.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
                return Err(err("check failed: cannot open the process token"));
            }
            let mut len = 0u32;
            // SAFETY: a size query with a null buffer is documented; then a buffer of that size (u64-aligned).
            unsafe {
                GetTokenInformation(tok, TOKEN_USER_CLASS, std::ptr::null_mut(), 0, &mut len)
            };
            let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
            let ok = unsafe {
                GetTokenInformation(
                    tok,
                    TOKEN_USER_CLASS,
                    buf.as_mut_ptr().cast(),
                    len,
                    &mut len,
                )
            };
            unsafe { CloseHandle(tok) };
            if ok == 0 {
                return Err(err("check failed: cannot read the process token user"));
            }
            Ok(User { buf })
        }
        /// TOKEN_USER starts with SID_AND_ATTRIBUTES, whose first field is the SID pointer.
        fn sid(&self) -> *mut c_void {
            // SAFETY: buf holds a TOKEN_USER written by GetTokenInformation.
            unsafe { *(self.buf.as_ptr() as *const *mut c_void) }
        }
        fn is(&self, sid: *mut c_void) -> bool {
            // SAFETY: both are valid SIDs (one from the token, one from a DACL or descriptor we hold).
            !sid.is_null() && unsafe { EqualSid(sid, self.sid()) } != 0
        }
        /// D:P(A;;FA;;;<user>)(A;;FA;;;SY). The SID string comes from the token, never from input (CWE-74).
        fn owner_only_sd(&self) -> Result<Local, String> {
            let mut s: *mut u16 = std::ptr::null_mut();
            // SAFETY: valid SID and out-pointer; the string is freed with LocalFree (via Local).
            if unsafe { ConvertSidToStringSidW(self.sid(), &mut s) } == 0 {
                return Err(err("check failed: cannot format the user SID"));
            }
            let s = Local(s.cast());
            let sid_str: Vec<u16> = {
                let p = s.0 as *const u16;
                let mut n = 0;
                // SAFETY: ConvertSidToStringSidW returns a NUL-terminated string.
                while unsafe { *p.add(n) } != 0 {
                    n += 1;
                }
                unsafe { std::slice::from_raw_parts(p, n) }.to_vec()
            };
            let mut sddl: Vec<u16> = "D:P(A;;FA;;;".encode_utf16().collect();
            sddl.extend(sid_str);
            sddl.extend(")(A;;FA;;;SY)".encode_utf16());
            sddl.push(0);
            let mut sd: *mut c_void = std::ptr::null_mut();
            // SAFETY: NUL-terminated SDDL and valid out-pointer.
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            } == 0
            {
                return Err(err(
                    "check failed: cannot build the owner-only security descriptor",
                ));
            }
            Ok(Local(sd))
        }
        /// Every allow ACE names this user, SYSTEM or Administrators; deny ACEs are fine; a NULL DACL or any other
        /// ACE type (object, callback, conditional) is unsafe.
        fn dacl_is_owner_only(&self, dacl: *mut c_void) -> bool {
            if dacl.is_null() {
                return false;
            }
            let mut info = AclSizeInformation::default();
            // SAFETY: valid ACL from GetSecurityInfo and a correctly sized out-struct.
            if unsafe {
                GetAclInformation(
                    dacl,
                    (&mut info as *mut AclSizeInformation).cast(),
                    std::mem::size_of::<AclSizeInformation>() as u32,
                    ACL_SIZE_INFORMATION_CLASS,
                )
            } == 0
            {
                return false;
            }
            for i in 0..info.ace_count {
                let mut ace: *mut c_void = std::ptr::null_mut();
                // SAFETY: i < AceCount; GetAce returns a pointer into the ACL.
                if unsafe { GetAce(dacl, i, &mut ace) } == 0 {
                    return false;
                }
                // SAFETY: every ACE starts with ACE_HEADER.
                match unsafe { (*(ace as *const AceHeader)).ace_type } {
                    ACCESS_DENIED_ACE_TYPE => continue,
                    ACCESS_ALLOWED_ACE_TYPE => {}
                    _ => return false,
                }
                // ACCESS_ALLOWED_ACE: header (4) + mask (4), then the SID.
                let sid = unsafe { (ace as *mut u8).add(8) }.cast::<c_void>();
                if self.is(sid)
                    || well_known(sid, WIN_LOCAL_SYSTEM_SID)
                    || well_known(sid, WIN_BUILTIN_ADMINISTRATORS_SID)
                {
                    continue;
                }
                return false;
            }
            true
        }
    }

    pub(crate) fn well_known(sid: *mut c_void, kind: i32) -> bool {
        // SAFETY: sid is a valid SID pointer.
        !sid.is_null() && unsafe { IsWellKnownSid(sid, kind) } != 0
    }

    pub fn load_or_create_seed(path: &Path) -> Result<[u8; 32], String> {
        let user = User::current()?;
        let w = wide(path)?;
        let flags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT;
        // Load: open the path itself, never what a reparse point points at (CWE-59). WRITE_DAC lets us tighten an
        // unsafe ACL; without it, fall back to a read-only check.
        // SAFETY: NUL-terminated path; no security attributes or template.
        let mut h = unsafe {
            CreateFileW(
                w.as_ptr(),
                GENERIC_READ | READ_CONTROL | WRITE_DAC,
                FILE_SHARE_READ,
                std::ptr::null(),
                OPEN_EXISTING,
                flags,
                std::ptr::null_mut(),
            )
        };
        let mut last = std::io::Error::last_os_error().raw_os_error();
        if h == INVALID_HANDLE && last == Some(ERROR_ACCESS_DENIED) {
            h = unsafe {
                CreateFileW(
                    w.as_ptr(),
                    GENERIC_READ | READ_CONTROL,
                    FILE_SHARE_READ,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    flags,
                    std::ptr::null_mut(),
                )
            };
            last = std::io::Error::last_os_error().raw_os_error();
        }
        if h == INVALID_HANDLE {
            if last == Some(ERROR_FILE_NOT_FOUND) {
                return create(&user, &w);
            }
            return Err(err("cannot be opened"));
        }
        // SAFETY: h is a valid handle we own; File closes it.
        let mut f = unsafe { std::fs::File::from_raw_handle(h) };
        let st = f.metadata().map_err(|_| err("is not a regular file"))?;
        // SAFETY: valid handle.
        if unsafe { GetFileType(f.as_raw_handle()) } != FILE_TYPE_DISK
            || st.file_attributes() & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0
        {
            return Err(err("is not a regular file"));
        }
        if st.len() > MAX_BYTES as u64 {
            return Err(err("is too large"));
        }
        let (mut owner, mut dacl, mut sd) = (
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        // SAFETY: valid handle and out-pointers; sd is freed by Local; owner and dacl point into it.
        if unsafe {
            GetSecurityInfo(
                f.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_INFO | DACL_INFO,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        } != 0
        {
            return Err(err("permissions can't be read"));
        }
        let _sd = Local(sd);
        if !user.dacl_is_owner_only(dacl) {
            // Older versions created the file with inherited ACLs (often readable by Users). Tighten a file this user
            // (or Administrators, the owner for elevated processes) owns; refuse any other owner (deny by default).
            if !(user.is(owner) || well_known(owner, WIN_BUILTIN_ADMINISTRATORS_SID)) {
                return Err(err(
                    "is readable by other accounts and owned by another user (fix its ACL)",
                ));
            }
            let new_sd = user.owner_only_sd()?;
            let (mut present, mut defaulted, mut new_dacl) = (0i32, 0i32, std::ptr::null_mut());
            // SAFETY: valid descriptor and out-pointers; the handle was opened with WRITE_DAC (else this fails).
            let ok = unsafe {
                GetSecurityDescriptorDacl(new_sd.0, &mut present, &mut new_dacl, &mut defaulted)
            } != 0
                && unsafe {
                    SetSecurityInfo(
                        f.as_raw_handle(),
                        SE_FILE_OBJECT,
                        DACL_INFO | PROTECTED_DACL_INFO,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        new_dacl,
                        std::ptr::null_mut(),
                    )
                } == 0;
            if !ok {
                return Err(err(
                    "permissions can't be restricted (set an owner-only ACL)",
                ));
            }
            warn(
                path,
                "readable by other accounts; its ACL is now owner-only",
            );
        }
        read_seed(&mut f)
    }

    /// CREATE_NEW never opens or overwrites anything at the path (including a planted reparse point), and the
    /// owner-only protected DACL is applied atomically at creation (CWE-59, CWE-367, CWE-732). Written through and
    /// flushed before use; deleted again if writing fails.
    fn create(user: &User, w: &[u16]) -> Result<[u8; 32], String> {
        let sd = user.owner_only_sd()?;
        let sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            sd: sd.0,
            inherit: 0,
        };
        // SAFETY: NUL-terminated path and a valid descriptor that outlives the call.
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                GENERIC_WRITE,
                0,
                &sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
                std::ptr::null_mut(),
            )
        };
        drop(sd);
        if h == INVALID_HANDLE {
            return Err(err("cannot be created"));
        }
        // SAFETY: h is a valid handle we own; File closes it.
        let mut f = unsafe { std::fs::File::from_raw_handle(h) };
        let (mut seed, mut text) = new_seed_text();
        let res = f.write_all(&text).and_then(|_| f.sync_all()); // sync_all = FlushFileBuffers
        wipe(&mut text);
        drop(f);
        if res.is_err() {
            wipe(&mut seed);
            // SAFETY: NUL-terminated path.
            unsafe { DeleteFileW(w.as_ptr()) };
            return Err(err("cannot be written"));
        }
        Ok(seed)
    }
}

/// Windows-only helpers for the tests (tests/unit.rs): whether a file's DACL lets Users, Everyone or Authenticated
/// Users in.
#[cfg(windows)]
#[doc(hidden)]
pub fn readable_by_others(path: &Path) -> bool {
    use std::ffi::c_void;
    #[link(name = "advapi32")]
    extern "system" {
        fn GetNamedSecurityInfoW(
            name: *const u16,
            kind: i32,
            info: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            sd: *mut *mut c_void,
        ) -> u32;
    }
    let w = imp::wide(path).expect("path");
    let (mut dacl, mut sd) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: valid path and out-pointers; sd freed below.
    let r = unsafe {
        GetNamedSecurityInfoW(
            w.as_ptr(),
            1,
            4,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    assert_eq!(r, 0, "GetNamedSecurityInfoW");
    let mut open = dacl.is_null();
    if !open {
        let mut info = imp::AclSizeInformation::default();
        unsafe {
            imp::GetAclInformation(
                dacl,
                (&mut info as *mut imp::AclSizeInformation).cast(),
                std::mem::size_of::<imp::AclSizeInformation>() as u32,
                2,
            )
        };
        for i in 0..info.ace_count {
            let mut ace: *mut c_void = std::ptr::null_mut();
            unsafe { imp::GetAce(dacl, i, &mut ace) };
            if unsafe { (*(ace as *const imp::AceHeader)).ace_type } == 0 {
                let sid = unsafe { (ace as *mut u8).add(8) }.cast::<c_void>();
                // WinBuiltinUsersSid 27, WinWorldSid 1, WinAuthenticatedUserSid 17
                if [27, 1, 17].iter().any(|k| imp::well_known(sid, *k)) {
                    open = true;
                }
            }
        }
    }
    unsafe { imp::LocalFree(sd) };
    open
}
