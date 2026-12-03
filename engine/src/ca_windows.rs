//! Windows ACLs for the local inspection CA. A pre-existing permissive store is rejected.

use std::ffi::c_void;
use std::fs::{self, File};
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::ptr::null_mut;
use std::slice;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION, EqualSid,
    GetAclInformation, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
    GetSecurityDescriptorOwner, GetTokenInformation, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

struct UserSid {
    // TOKEN_USER contains a SID pointer into this aligned buffer.
    _buffer: Vec<usize>,
    sid: PSID,
}

impl UserSid {
    fn current() -> io::Result<Self> {
        let mut token: HANDLE = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut required = 0;
        unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut required) };
        if required < size_of::<TOKEN_USER>() as u32 || required > 64 * 1024 {
            unsafe { CloseHandle(token) };
            return Err(invalid_acl());
        }
        let words = (required as usize).div_ceil(size_of::<usize>());
        let mut buffer = vec![0usize; words];
        let result = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                required,
                &mut required,
            )
        };
        let error = io::Error::last_os_error();
        unsafe { CloseHandle(token) };
        if result == 0 {
            return Err(error);
        }
        let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        if sid.is_null() {
            return Err(invalid_acl());
        }
        Ok(Self {
            _buffer: buffer,
            sid,
        })
    }

    fn as_string(&self) -> io::Result<String> {
        let mut text = null_mut();
        if unsafe { ConvertSidToStringSidW(self.sid, &mut text) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut length = 0;
        while length < 256 && unsafe { *text.add(length) } != 0 {
            length += 1;
        }
        let result = if length == 256 {
            Err(invalid_acl())
        } else {
            String::from_utf16(unsafe { slice::from_raw_parts(text, length) })
                .map_err(|_| invalid_acl())
        };
        unsafe { LocalFree(text.cast()) };
        result
    }
}

fn to_wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

fn private_descriptor(user: &UserSid, directory: bool) -> io::Result<Descriptor> {
    let inherit = if directory { "OICI" } else { "" };
    let sddl = format!(
        "D:P(A;{inherit};FA;;;{})(A;{inherit};FA;;;SY)",
        user.as_string()?
    );
    let wide: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(Descriptor(descriptor))
}

fn attributes(descriptor: &Descriptor) -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    }
}

pub(super) fn check_parent(parent: &Path) -> io::Result<()> {
    let info = fs::symlink_metadata(parent)?;
    if !info.is_dir() || info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(invalid_acl());
    }
    Ok(())
}

pub(super) fn create_directory(path: &Path) -> io::Result<()> {
    let user = UserSid::current()?;
    let descriptor = private_descriptor(&user, true)?;
    let attributes = attributes(&descriptor);
    if unsafe { CreateDirectoryW(to_wide(path).as_ptr(), &attributes) } == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(error);
        }
    }
    Ok(())
}

pub(super) fn create_private_file(path: &Path) -> io::Result<File> {
    let user = UserSid::current()?;
    let descriptor = private_descriptor(&user, false)?;
    let attributes = attributes(&descriptor);
    let handle = unsafe {
        CreateFileW(
            to_wide(path).as_ptr(),
            FILE_GENERIC_WRITE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(handle) })
}

pub(super) fn check_private(path: &Path, directory: bool) -> io::Result<()> {
    let info = fs::symlink_metadata(path)?;
    if info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(invalid_acl());
    }
    let user = UserSid::current()?;
    let expected = private_descriptor(&user, directory)?;
    let mut actual = null_mut();
    let code = unsafe {
        GetNamedSecurityInfoW(
            to_wide(path).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut actual,
        )
    };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let actual = Descriptor(actual);
    let mut owner: PSID = null_mut();
    let mut defaulted = 0;
    let mut control = 0;
    let mut revision = 0;
    if unsafe { GetSecurityDescriptorOwner(actual.0, &mut owner, &mut defaulted) } == 0
        || owner.is_null()
        || unsafe { EqualSid(owner, user.sid) } == 0
        || unsafe { GetSecurityDescriptorControl(actual.0, &mut control, &mut revision) } == 0
        || control & SE_DACL_PROTECTED == 0
        || acl_bytes(actual.0)? != acl_bytes(expected.0)?
    {
        return Err(invalid_acl());
    }
    Ok(())
}

fn acl_bytes(descriptor: PSECURITY_DESCRIPTOR) -> io::Result<Vec<u8>> {
    let mut present = 0;
    let mut defaulted = 0;
    let mut acl: *mut ACL = null_mut();
    if unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut acl, &mut defaulted) } == 0
        || present == 0
        || acl.is_null()
    {
        return Err(invalid_acl());
    }
    let mut size = ACL_SIZE_INFORMATION::default();
    if unsafe {
        GetAclInformation(
            acl,
            (&mut size as *mut ACL_SIZE_INFORMATION).cast::<c_void>(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
        || size.AclBytesInUse < size_of::<ACL>() as u32
        || size.AclBytesInUse > 16 * 1024
    {
        return Err(invalid_acl());
    }
    Ok(unsafe { slice::from_raw_parts(acl.cast::<u8>(), size.AclBytesInUse as usize) }.to_vec())
}

fn invalid_acl() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "The local CA store needs a private Windows ACL",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::LocalCa;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn normal_ca_uses_private_acl_and_inherited_store_is_rejected() {
        let tag = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let scratch =
            std::env::temp_dir().join(format!("wiresift-ca-acl-{}-{tag}", std::process::id()));
        fs::create_dir(&scratch).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(scratch.clone());

        let legacy = scratch.join("legacy");
        fs::create_dir(&legacy).unwrap();
        assert!(LocalCa::ensure(&legacy).is_err());

        let directory = scratch.join("private");
        LocalCa::ensure(&directory).unwrap();
        check_private(&directory, true).unwrap();
        check_private(&directory.join("key.pem"), false).unwrap();
        LocalCa::load(&directory).unwrap();

        let inherited_key = directory.join("inherited-key.pem");
        File::create(&inherited_key).unwrap();
        assert!(check_private(&inherited_key, false).is_err());
    }
}
