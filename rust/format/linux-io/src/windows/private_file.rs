// SPDX-License-Identifier: AGPL-3.0-or-later
//! Private, seekable scratch files created relative to a pinned Windows directory.

use std::{
    ffi::c_void,
    fs::File,
    io,
    os::windows::ffi::{OsStrExt, OsStringExt},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
    path::Path,
    ptr,
};

type Handle = *mut c_void;

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER_CLASS: i32 = 1;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_NO_TOKEN: u32 = 1008;
const FILE_PERSISTENT_ACLS: u32 = 0x0000_0008;
const FILE_ATTRIBUTE_TEMPORARY: u32 = 0x0000_0100;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;
const FILE_TRAVERSE: u32 = 0x0000_0020;
const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
const READ_CONTROL: u32 = 0x0002_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_ALL_ACCESS: u32 = 0x001f_01ff;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const FILE_SHARE_DELETE: u32 = 0x0000_0004;
const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_ATTRIBUTE_TAG_INFO_CLASS: i32 = 9;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
const FILE_CREATE: u32 = 2;
const FILE_CREATED: usize = 2;
const FILE_OPEN: u32 = 1;
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const STATUS_OBJECT_NAME_COLLISION: i32 = 0xc000_0035u32 as i32;
const ACL_REVISION: u32 = 2;
const SE_DACL_PROTECTED: u16 = 0x1000;
const SE_FILE_OBJECT: i32 = 1;
const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const FILE_ALL_ACCESS_ACE_TYPE: u8 = 0;
const ACL_SIZE_INFORMATION_CLASS: i32 = 2;
const FILE_RENAME_INFORMATION_CLASS: i32 = 10;
const FILE_DISPOSITION_INFO_CLASS: i32 = 4;
const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00a8;
const MAXIMUM_REPARSE_DATA_BUFFER_SIZE: usize = 16 * 1024;

#[repr(C)]
struct SidAndAttributes {
    sid: *mut c_void,
    _attributes: u32,
}

#[repr(C)]
struct TokenUser {
    user: SidAndAttributes,
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: Handle,
    object_name: *mut UnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

#[repr(C)]
union IoStatusValue {
    status: i32,
    pointer: *mut c_void,
}

#[repr(C)]
struct IoStatusBlock {
    status: IoStatusValue,
    information: usize,
}

#[repr(C)]
struct FileAttributeTagInfo {
    attributes: u32,
    reparse_tag: u32,
}

#[repr(C)]
struct FileRenameInformation {
    replace_if_exists: u8,
    root_directory: Handle,
    file_name_length: u32,
    file_name: [u16; 1],
}

#[repr(C)]
struct AclHeader {
    _revision: u8,
    _sbz1: u8,
    _size: u16,
    _ace_count: u16,
    _sbz2: u16,
}

#[repr(C)]
struct AclSizeInformation {
    ace_count: u32,
    acl_bytes_in_use: u32,
    acl_bytes_free: u32,
}

#[repr(C)]
struct AceHeader {
    ace_type: u8,
    ace_flags: u8,
    ace_size: u16,
}

#[repr(C)]
struct AccessAllowedAce {
    header: AceHeader,
    mask: u32,
    _sid_start: u32,
}

struct SidStorage(Vec<usize>);

impl SidStorage {
    fn as_ptr(&self) -> *mut c_void {
        self.0.as_ptr().cast_mut().cast()
    }
}

struct SecurityDescriptorStorage {
    descriptor: [usize; 5],
    _acl: Vec<usize>,
    owner: SidStorage,
}

impl SecurityDescriptorStorage {
    fn new() -> io::Result<Self> {
        let owner = current_user_sid()?;
        #[expect(unsafe_code, reason = "measure the current user SID for the ACL")]
        let sid_length = unsafe { get_length_sid(owner.as_ptr()) } as usize;
        if sid_length == 0 {
            return Err(io::Error::last_os_error());
        }
        let acl_length = std::mem::size_of::<AclHeader>()
            .checked_add(
                std::mem::size_of::<AccessAllowedAce>() - std::mem::size_of::<u32>() + sid_length,
            )
            .filter(|length| *length <= u16::MAX as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "owner SID is too large"))?;
        let mut acl = vec![0usize; acl_length.div_ceil(std::mem::size_of::<usize>())];
        let acl_ptr = acl.as_mut_ptr().cast::<c_void>();
        // SAFETY: `acl` is aligned storage with the exact ACL capacity computed above.
        #[expect(unsafe_code, reason = "initialize the Windows DACL buffer")]
        let initialized = unsafe { initialize_acl(acl_ptr, acl_length as u32, ACL_REVISION) };
        if initialized == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the ACL buffer is initialized and owner is a validated token SID.
        #[expect(
            unsafe_code,
            reason = "grant the current user access to its scratch file"
        )]
        let added = unsafe {
            add_access_allowed_ace(acl_ptr, ACL_REVISION, FILE_ALL_ACCESS, owner.as_ptr())
        };
        if added == 0 {
            return Err(io::Error::last_os_error());
        }

        let mut descriptor = [0usize; 5];
        let descriptor_ptr = descriptor.as_mut_ptr().cast::<c_void>();
        // SAFETY: `descriptor` is large and aligned enough for an absolute
        // SECURITY_DESCRIPTOR on both supported Windows pointer widths.
        #[expect(unsafe_code, reason = "initialize a Windows security descriptor")]
        let valid = unsafe { initialize_security_descriptor(descriptor_ptr, 1) };
        if valid == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: owner points into live aligned SID storage retained by `self`.
        #[expect(unsafe_code, reason = "set the scratch file owner SID")]
        let set_owner = unsafe { set_security_descriptor_owner(descriptor_ptr, owner.as_ptr(), 0) };
        if set_owner == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: ACL and SID storage both outlive the NtCreateFile call.
        #[expect(unsafe_code, reason = "attach the explicit owner-only DACL")]
        let set_dacl = unsafe { set_security_descriptor_dacl(descriptor_ptr, 1, acl_ptr, 0) };
        if set_dacl == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the descriptor has a present DACL; block inherited parent ACEs.
        #[expect(unsafe_code, reason = "protect the explicit DACL from inheritance")]
        let protected = unsafe {
            set_security_descriptor_control(descriptor_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED)
        };
        if protected == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            descriptor,
            _acl: acl,
            owner,
        })
    }

    fn as_ptr(&mut self) -> *mut c_void {
        self.descriptor.as_mut_ptr().cast()
    }

    fn owner(&self) -> *mut c_void {
        self.owner.as_ptr()
    }
}

struct SecurityDescriptorHandle(Handle);

impl Drop for SecurityDescriptorHandle {
    fn drop(&mut self) {
        // SAFETY: GetSecurityInfo allocated this buffer with LocalAlloc.
        #[expect(unsafe_code, reason = "release the queried security descriptor")]
        unsafe {
            local_free(self.0);
        }
    }
}

#[link(name = "kernel32")]
#[expect(unsafe_code, reason = "Windows kernel32 FFI declarations")]
unsafe extern "system" {
    #[link_name = "GetCurrentProcess"]
    fn get_current_process() -> Handle;
    #[link_name = "GetCurrentThread"]
    fn get_current_thread() -> Handle;
    #[link_name = "GetLastError"]
    fn get_last_error() -> u32;
    #[link_name = "CreateFileW"]
    fn create_file_w(
        name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attributes: *mut c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: Handle,
    ) -> Handle;
    #[link_name = "GetFileInformationByHandleEx"]
    fn get_file_information_by_handle_ex(
        handle: Handle,
        information_class: i32,
        information: *mut c_void,
        size: u32,
    ) -> i32;
    #[link_name = "GetFileType"]
    fn get_file_type(handle: Handle) -> u32;
    #[link_name = "CloseHandle"]
    fn close_handle(handle: Handle) -> i32;
    #[link_name = "SetFileInformationByHandle"]
    fn set_file_information_by_handle(
        handle: Handle,
        information_class: i32,
        information: *mut c_void,
        size: u32,
    ) -> i32;
    #[link_name = "GetVolumeInformationByHandleW"]
    fn get_volume_information_by_handle_w(
        handle: Handle,
        volume_name: *mut u16,
        volume_name_size: u32,
        serial_number: *mut u32,
        maximum_component_length: *mut u32,
        file_system_flags: *mut u32,
        file_system_name: *mut u16,
        file_system_name_size: u32,
    ) -> i32;
    #[link_name = "DeviceIoControl"]
    fn device_io_control(
        handle: Handle,
        control_code: u32,
        input: *mut c_void,
        input_size: u32,
        output: *mut c_void,
        output_size: u32,
        bytes_returned: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    #[link_name = "LocalFree"]
    fn local_free(memory: Handle) -> Handle;
    #[link_name = "GetFinalPathNameByHandleW"]
    fn get_final_path_name_by_handle_w(
        handle: Handle,
        path: *mut u16,
        path_length: u32,
        flags: u32,
    ) -> u32;
}

#[link(name = "advapi32")]
#[expect(unsafe_code, reason = "Windows security API FFI declarations")]
unsafe extern "system" {
    #[link_name = "OpenProcessToken"]
    fn open_process_token(process: Handle, desired_access: u32, token: *mut Handle) -> i32;
    #[link_name = "OpenThreadToken"]
    fn open_thread_token(
        thread: Handle,
        desired_access: u32,
        open_as_self: i32,
        token: *mut Handle,
    ) -> i32;
    #[link_name = "GetTokenInformation"]
    fn get_token_information(
        token: Handle,
        information_class: i32,
        information: *mut c_void,
        information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    #[link_name = "GetLengthSid"]
    fn get_length_sid(sid: *mut c_void) -> u32;
    #[link_name = "EqualSid"]
    fn equal_sid(left: *mut c_void, right: *mut c_void) -> i32;
    #[link_name = "InitializeAcl"]
    fn initialize_acl(acl: *mut c_void, acl_length: u32, revision: u32) -> i32;
    #[link_name = "AddAccessAllowedAce"]
    fn add_access_allowed_ace(acl: *mut c_void, revision: u32, mask: u32, sid: *mut c_void) -> i32;
    #[link_name = "InitializeSecurityDescriptor"]
    fn initialize_security_descriptor(descriptor: *mut c_void, revision: u32) -> i32;
    #[link_name = "SetSecurityDescriptorOwner"]
    fn set_security_descriptor_owner(
        descriptor: *mut c_void,
        owner: *mut c_void,
        owner_defaulted: i32,
    ) -> i32;
    #[link_name = "SetSecurityDescriptorDacl"]
    fn set_security_descriptor_dacl(
        descriptor: *mut c_void,
        dacl_present: i32,
        dacl: *mut c_void,
        dacl_defaulted: i32,
    ) -> i32;
    #[link_name = "SetSecurityDescriptorControl"]
    fn set_security_descriptor_control(
        descriptor: *mut c_void,
        control_bits_of_interest: u16,
        control_bits_to_set: u16,
    ) -> i32;
    #[link_name = "GetSecurityInfo"]
    fn get_security_info(
        handle: Handle,
        object_type: i32,
        security_information: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        security_descriptor: *mut Handle,
    ) -> u32;
    #[link_name = "GetSecurityDescriptorControl"]
    fn get_security_descriptor_control(
        descriptor: *mut c_void,
        control: *mut u16,
        revision: *mut u32,
    ) -> i32;
    #[link_name = "GetSecurityDescriptorDacl"]
    fn get_security_descriptor_dacl(
        descriptor: *mut c_void,
        dacl_present: *mut i32,
        dacl: *mut *mut c_void,
        dacl_defaulted: *mut i32,
    ) -> i32;
    #[link_name = "GetAclInformation"]
    fn get_acl_information(
        acl: *mut c_void,
        information: *mut c_void,
        information_length: u32,
        information_class: i32,
    ) -> i32;
    #[link_name = "GetAce"]
    fn get_ace(acl: *mut c_void, index: u32, ace: *mut *mut c_void) -> i32;
}

#[link(name = "ntdll")]
#[expect(
    unsafe_code,
    reason = "NtCreateFile is the Windows root-handle-relative create API"
)]
unsafe extern "system" {
    #[link_name = "NtCreateFile"]
    fn nt_create_file(
        file_handle: *mut Handle,
        desired_access: u32,
        object_attributes: *mut ObjectAttributes,
        io_status_block: *mut IoStatusBlock,
        allocation_size: *mut i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *mut c_void,
        ea_length: u32,
    ) -> i32;
    #[link_name = "RtlNtStatusToDosError"]
    fn rtl_nt_status_to_dos_error(status: i32) -> u32;
    #[link_name = "NtSetInformationFile"]
    fn nt_set_information_file(
        file_handle: Handle,
        io_status_block: *mut IoStatusBlock,
        file_information: *mut c_void,
        length: u32,
        information_class: i32,
    ) -> i32;
}

fn current_caller_token() -> io::Result<OwnedHandle> {
    let mut token = ptr::null_mut();
    // SAFETY: GetCurrentThread returns a pseudo-handle; OpenThreadToken writes
    // one owned token handle when this thread is impersonating a caller.
    #[expect(unsafe_code, reason = "query the effective thread token")]
    let thread_opened =
        unsafe { open_thread_token(get_current_thread(), TOKEN_QUERY, 1, &mut token) };
    if thread_opened != 0 {
        // SAFETY: OpenThreadToken returned a new owned token handle.
        #[expect(unsafe_code, reason = "take ownership of the effective thread token")]
        return Ok(unsafe { OwnedHandle::from_raw_handle(token as RawHandle) });
    }
    #[expect(unsafe_code, reason = "read the thread-token query error")]
    let thread_error = unsafe { get_last_error() };
    if thread_error != ERROR_NO_TOKEN {
        return Err(io::Error::from_raw_os_error(thread_error as i32));
    }

    // Fall back to the process token only when OpenThreadToken reports that the
    // caller is not impersonating. Any other thread-token error fails closed.
    // SAFETY: GetCurrentProcess returns a pseudo-handle; OpenProcessToken writes
    // one owned token handle to `token` on success.
    #[expect(
        unsafe_code,
        reason = "query the process token when no thread token exists"
    )]
    let process_opened =
        unsafe { open_process_token(get_current_process(), TOKEN_QUERY, &mut token) };
    if process_opened == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken returned a new owned token handle.
    #[expect(unsafe_code, reason = "take ownership of the process token handle")]
    Ok(unsafe { OwnedHandle::from_raw_handle(token as RawHandle) })
}

fn current_user_sid() -> io::Result<SidStorage> {
    let token = current_caller_token()?;
    let mut required = 0u32;
    // SAFETY: this is the documented sizing call with an empty output buffer.
    #[expect(unsafe_code, reason = "size the TOKEN_USER query")]
    let sized = unsafe {
        get_token_information(
            token.as_raw_handle() as Handle,
            TOKEN_USER_CLASS,
            ptr::null_mut(),
            0,
            &mut required,
        )
    };
    #[expect(unsafe_code, reason = "read the sizing call's Win32 error")]
    let sizing_error = unsafe { get_last_error() };
    if sized != 0 || sizing_error != ERROR_INSUFFICIENT_BUFFER {
        return Err(io::Error::last_os_error());
    }
    if required < std::mem::size_of::<TokenUser>() as u32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows returned a short TOKEN_USER record",
        ));
    }
    let mut token_user = vec![0usize; (required as usize).div_ceil(std::mem::size_of::<usize>())];
    // SAFETY: the allocated, aligned output buffer is at least `required` bytes.
    #[expect(unsafe_code, reason = "read TOKEN_USER from the process token")]
    let read = unsafe {
        get_token_information(
            token.as_raw_handle() as Handle,
            TOKEN_USER_CLASS,
            token_user.as_mut_ptr().cast(),
            required,
            &mut required,
        )
    };
    if read == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful TokenUser information begins with SID_AND_ATTRIBUTES.
    #[expect(
        unsafe_code,
        reason = "read the SID pointer returned by GetTokenInformation"
    )]
    let sid = unsafe { (*token_user.as_ptr().cast::<TokenUser>()).user.sid };
    if sid.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows returned a null process user SID",
        ));
    }
    // SAFETY: `sid` points into the live token_user buffer and is a valid SID.
    #[expect(unsafe_code, reason = "copy the process user SID into owned storage")]
    let sid_length = unsafe { get_length_sid(sid) } as usize;
    if sid_length == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut sid_storage = vec![0usize; sid_length.div_ceil(std::mem::size_of::<usize>())];
    // SAFETY: the destination is aligned, large enough, and both SID buffers are live.
    #[expect(unsafe_code, reason = "copy the validated current-user SID")]
    unsafe {
        ptr::copy_nonoverlapping(
            sid.cast::<u8>(),
            sid_storage.as_mut_ptr().cast(),
            sid_length,
        );
    }
    Ok(SidStorage(sid_storage))
}

fn open_directory(path: &Path) -> io::Result<File> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty scratch directory",
        ));
    }
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "scratch directory contains a NUL character",
        ));
    }
    wide.push(0);
    // SAFETY: `wide` is NUL-terminated and remains live for the CreateFileW call.
    #[expect(unsafe_code, reason = "open and pin the supplied scratch directory")]
    let handle = unsafe {
        create_file_w(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle as isize == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: this is the new owning handle returned by CreateFileW.
    #[expect(unsafe_code, reason = "take ownership of the pinned directory handle")]
    let directory = unsafe { File::from_raw_handle(handle as RawHandle) };
    Ok(directory)
}

fn check_scratch_parent(directory: &File) -> io::Result<()> {
    let handle = directory.as_raw_handle() as Handle;
    let mut attributes = FileAttributeTagInfo {
        attributes: 0,
        reparse_tag: 0,
    };
    // SAFETY: `attributes` is the correct output structure for class 9.
    #[expect(
        unsafe_code,
        reason = "inspect the opened directory without reopening its path"
    )]
    let queried = unsafe {
        get_file_information_by_handle_ex(
            handle,
            FILE_ATTRIBUTE_TAG_INFO_CLASS,
            (&mut attributes as *mut FileAttributeTagInfo).cast(),
            std::mem::size_of::<FileAttributeTagInfo>() as u32,
        )
    };
    if queried == 0 {
        return Err(io::Error::last_os_error());
    }
    if attributes.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || attributes.attributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "scratch parent must be a real directory, not a reparse point",
        ));
    }
    require_persistent_acls(directory)
}

pub(super) fn require_persistent_acls(directory: &File) -> io::Result<()> {
    let mut volume_flags = 0u32;
    // SAFETY: only `volume_flags` is an output; null optional buffers are permitted.
    #[expect(unsafe_code, reason = "require a filesystem that enforces file ACLs")]
    let volume_queried = unsafe {
        get_volume_information_by_handle_w(
            directory.as_raw_handle() as Handle,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut volume_flags,
            ptr::null_mut(),
            0,
        )
    };
    if volume_queried == 0 {
        return Err(io::Error::last_os_error());
    }
    if volume_flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "filesystem does not enforce persistent ACLs",
        ));
    }
    Ok(())
}

fn checked_component(name: &std::ffi::OsStr) -> io::Result<Vec<u16>> {
    let wide: Vec<u16> = name.encode_wide().collect();
    let base_end = wide
        .iter()
        .position(|value| *value == b'.' as u16)
        .unwrap_or(wide.len());
    let mut base: String = String::from_utf16_lossy(&wide[..base_end]).to_ascii_uppercase();
    while base.ends_with(' ') || base.ends_with('.') {
        base.pop();
    }
    let reserved = matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) || (base.len() == 4
        && (base.starts_with("COM") || base.starts_with("LPT"))
        && matches!(base.as_bytes()[3], b'1'..=b'9'))
        || (base.chars().count() == 4
            && (base.starts_with("COM") || base.starts_with("LPT"))
            && matches!(base.chars().last(), Some('¹' | '²' | '³')));
    if wide.is_empty()
        || wide.iter().any(|value| {
            *value < 32 || matches!(*value, 0 | 47 | 92 | 58 | 60 | 62 | 34 | 124 | 63 | 42)
        })
        || wide == [b'.' as u16]
        || wide == [b'.' as u16, b'.' as u16]
        || wide
            .last()
            .is_some_and(|value| *value == 46 || *value == 32)
        || reserved
        || wide.len() > (u16::MAX as usize / std::mem::size_of::<u16>()) - 1
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Windows child name must be one valid path component",
        ));
    }
    Ok(wide)
}

pub(super) fn validate_path_component(name: &std::ffi::OsStr) -> io::Result<()> {
    checked_component(name).map(|_| ())
}

fn make_unicode(wide: &mut [u16]) -> io::Result<UnicodeString> {
    let byte_length = wide
        .len()
        .checked_mul(std::mem::size_of::<u16>())
        .filter(|length| *length <= u16::MAX as usize)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "name is too long"))?;
    Ok(UnicodeString {
        length: byte_length as u16,
        maximum_length: byte_length as u16,
        buffer: wide.as_mut_ptr(),
    })
}

pub(super) fn reopen_directory_for_enumeration(directory: &File) -> io::Result<File> {
    // An empty name relative to the pinned directory opens that same directory
    // as a new synchronous file object with an independent enumeration cursor.
    let mut object_name = UnicodeString {
        length: 0,
        maximum_length: 0,
        buffer: ptr::null_mut(),
    };
    let mut attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: directory.as_raw_handle() as Handle,
        object_name: &mut object_name,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: ptr::null_mut(),
        security_quality_of_service: ptr::null_mut(),
    };
    let mut io_status = IoStatusBlock {
        status: IoStatusValue { status: 0 },
        information: 0,
    };
    let mut handle = ptr::null_mut();
    // SAFETY: all NT structures and the UTF-16 name remain live for the call;
    // the pinned root handle scopes resolution and NtCreateFile returns an owned handle.
    #[expect(
        unsafe_code,
        reason = "reopen a pinned directory relative to its handle"
    )]
    let status = unsafe {
        nt_create_file(
            &mut handle,
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &mut attributes,
            &mut io_status,
            ptr::null_mut(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
            ptr::null_mut(),
            0,
        )
    };
    if status < 0 {
        return Err(io::Error::other(format!(
            "NtCreateFile relative directory reopen failed with NTSTATUS 0x{:08X}",
            status as u32
        )));
    }
    if handle.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "NtCreateFile relative directory reopen returned a null handle",
        ));
    }
    // SAFETY: NtCreateFile returned a new owned handle, transferred to File.
    #[expect(unsafe_code, reason = "take ownership of the reopened handle")]
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn open_relative(
    parent: &File,
    name: &std::ffi::OsStr,
    directory: bool,
    movable: bool,
    allow_reparse: bool,
    allow_parent: bool,
    read_data: bool,
) -> io::Result<File> {
    let mut wide = if allow_parent && name == std::ffi::OsStr::new("..") {
        vec![b'.' as u16, b'.' as u16]
    } else {
        checked_component(name)?
    };
    let mut unicode = make_unicode(&mut wide)?;
    let mut attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: parent.as_raw_handle() as Handle,
        object_name: &mut unicode,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: ptr::null_mut(),
        security_quality_of_service: ptr::null_mut(),
    };
    let mut io_status = IoStatusBlock {
        status: IoStatusValue { status: 0 },
        information: 0,
    };
    let mut handle = ptr::null_mut();
    let mut desired_access = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    if directory {
        desired_access |= FILE_LIST_DIRECTORY | FILE_TRAVERSE;
    } else if read_data {
        desired_access |= 0x0000_0001; // FILE_READ_DATA
    }
    if movable {
        desired_access |= 0x0001_0000; // DELETE
    }
    let share_access = if movable || directory {
        FILE_SHARE_READ | FILE_SHARE_WRITE
    } else {
        FILE_SHARE_READ
    };
    // SAFETY: name, OBJECT_ATTRIBUTES, status block and parent handle remain live
    // for this synchronous root-relative NtCreateFile call.
    #[expect(unsafe_code, reason = "open a child relative to a pinned directory")]
    let status = unsafe {
        nt_create_file(
            &mut handle,
            desired_access,
            &mut attributes,
            &mut io_status,
            ptr::null_mut(),
            0,
            share_access,
            FILE_OPEN,
            (if directory {
                FILE_DIRECTORY_FILE
            } else {
                FILE_NON_DIRECTORY_FILE
            }) | FILE_SYNCHRONOUS_IO_NONALERT
                | FILE_OPEN_REPARSE_POINT,
            ptr::null_mut(),
            0,
        )
    };
    if status < 0 {
        return Err(nt_error(status));
    }
    if handle.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "NtCreateFile returned a null handle",
        ));
    }
    // SAFETY: NtCreateFile returned a new owned handle.
    #[expect(unsafe_code, reason = "take ownership of the opened child handle")]
    let file = unsafe { File::from_raw_handle(handle as RawHandle) };
    if io_status.information != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "NtCreateFile did not open an existing child",
        ));
    }
    let mut tag = FileAttributeTagInfo {
        attributes: 0,
        reparse_tag: 0,
    };
    // SAFETY: `tag` is the documented output layout for FileAttributeTagInfo.
    #[expect(unsafe_code, reason = "reject reparse-point children by handle")]
    let queried = unsafe {
        get_file_information_by_handle_ex(
            handle,
            FILE_ATTRIBUTE_TAG_INFO_CLASS,
            (&mut tag as *mut FileAttributeTagInfo).cast(),
            std::mem::size_of::<FileAttributeTagInfo>() as u32,
        )
    };
    if queried == 0 {
        return Err(io::Error::last_os_error());
    }
    if (tag.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 && !allow_reparse)
        || (tag.attributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Windows child has an unexpected type or is a reparse point",
        ));
    }
    #[expect(
        unsafe_code,
        reason = "reject non-disk handles by their Windows file type"
    )]
    let file_type = unsafe { get_file_type(handle) };
    if !directory && file_type != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "child is not a disk file",
        ));
    }
    Ok(file)
}

pub(super) fn open_directory_root(path: &Path) -> io::Result<File> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.is_empty() || wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Windows root path",
        ));
    }
    wide.push(0);
    // SAFETY: `wide` remains alive through CreateFileW.
    #[expect(unsafe_code, reason = "pin a drive or UNC filesystem root")]
    let handle = unsafe {
        create_file_w(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle as isize == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned a new owned handle.
    #[expect(unsafe_code, reason = "take ownership of the filesystem root handle")]
    let root = unsafe { File::from_raw_handle(handle as RawHandle) };
    let mut tag = FileAttributeTagInfo {
        attributes: 0,
        reparse_tag: 0,
    };
    #[expect(unsafe_code, reason = "validate the opened filesystem root")]
    let queried = unsafe {
        get_file_information_by_handle_ex(
            handle,
            FILE_ATTRIBUTE_TAG_INFO_CLASS,
            (&mut tag as *mut FileAttributeTagInfo).cast(),
            std::mem::size_of::<FileAttributeTagInfo>() as u32,
        )
    };
    if queried == 0 {
        return Err(io::Error::last_os_error());
    }
    if tag.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || tag.attributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "filesystem root is not a plain directory",
        ));
    }
    Ok(root)
}

pub(super) fn open_child_directory(parent: &File, name: &std::ffi::OsStr) -> io::Result<File> {
    open_relative(parent, name, true, false, false, false, false)
}

pub(super) fn open_directory_entry(parent: &File, name: &std::ffi::OsStr) -> io::Result<File> {
    open_relative(parent, name, true, false, true, false, false)
}

pub(super) fn open_child_file(parent: &File, name: &std::ffi::OsStr) -> io::Result<File> {
    open_relative(parent, name, false, false, false, false, true)
}

pub(super) fn open_child_metadata_file(parent: &File, name: &std::ffi::OsStr) -> io::Result<File> {
    open_relative(parent, name, false, false, false, false, false)
}

pub(super) fn open_child_entry(parent: &File, name: &std::ffi::OsStr) -> io::Result<File> {
    // Entry replacement needs metadata and reparse bytes, never payload access.
    open_relative(parent, name, false, false, true, false, false)
}

pub(super) fn open_movable_child(
    parent: &File,
    name: &std::ffi::OsStr,
    directory: bool,
) -> io::Result<File> {
    open_relative(parent, name, directory, true, false, false, !directory)
}

pub(super) fn open_parent_directory(parent: &File) -> io::Result<File> {
    open_relative(
        parent,
        std::ffi::OsStr::new(".."),
        true,
        false,
        false,
        true,
        false,
    )
}

pub(super) fn reparse_data(file: &File) -> io::Result<Vec<u8>> {
    let mut data = vec![0u8; MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
    let mut returned = 0u32;
    // SAFETY: output is a live bounded buffer, and synchronous DeviceIoControl
    // writes its byte count to `returned`; this handle is pinned to the entry.
    #[expect(unsafe_code, reason = "read reparse data from the pinned entry")]
    let result = unsafe {
        device_io_control(
            file.as_raw_handle() as Handle,
            FSCTL_GET_REPARSE_POINT,
            ptr::null_mut(),
            0,
            data.as_mut_ptr().cast(),
            data.len() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    let returned = usize::try_from(returned)
        .ok()
        .filter(|length| *length <= data.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid reparse data size"))?;
    data.truncate(returned);
    Ok(data)
}

pub(super) fn path_from_handle(file: &File) -> io::Result<std::path::PathBuf> {
    final_path(file.as_raw_handle() as Handle)
}

fn create_private_child(
    parent: &File,
    name: &std::ffi::OsStr,
    directory: bool,
) -> io::Result<File> {
    require_persistent_acls(parent)?;
    let mut descriptor = SecurityDescriptorStorage::new()?;
    let mut wide = checked_component(name)?;
    let mut unicode = make_unicode(&mut wide)?;
    let mut attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: parent.as_raw_handle() as Handle,
        object_name: &mut unicode,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: descriptor.as_ptr(),
        security_quality_of_service: ptr::null_mut(),
    };
    let mut io_status = IoStatusBlock {
        status: IoStatusValue { status: 0 },
        information: 0,
    };
    let mut handle = ptr::null_mut();
    let options = if directory {
        FILE_DIRECTORY_FILE
    } else {
        FILE_NON_DIRECTORY_FILE
    };
    // SAFETY: all buffers and parent handle remain live through the synchronous
    // exclusive create. The protected owner DACL is applied atomically.
    #[expect(
        unsafe_code,
        reason = "create a private child relative to a pinned directory"
    )]
    let status = unsafe {
        nt_create_file(
            &mut handle,
            FILE_ALL_ACCESS,
            &mut attributes,
            &mut io_status,
            ptr::null_mut(),
            if directory {
                FILE_ATTRIBUTE_DIRECTORY
            } else {
                0
            },
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_CREATE,
            options | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
            ptr::null_mut(),
            0,
        )
    };
    if status < 0 {
        return Err(nt_error(status));
    }
    if handle.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "NtCreateFile returned a null private handle",
        ));
    }
    // SAFETY: NtCreateFile returned an owned handle.
    #[expect(unsafe_code, reason = "take ownership of the private child handle")]
    let file = unsafe { File::from_raw_handle(handle as RawHandle) };
    if io_status.information != FILE_CREATED {
        let _ = delete_by_handle(&file);
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "private child was not newly created",
        ));
    }
    if let Err(error) = verify_private_acl(handle, descriptor.owner()) {
        if let Err(cleanup_error) = delete_by_handle(&file) {
            return Err(io::Error::new(
                error.kind(),
                format!("{error}; failed to remove private child after ACL verification failure: {cleanup_error}"),
            ));
        }
        return Err(error);
    }
    Ok(file)
}

pub(super) fn create_private_file(parent: &File, name: &std::ffi::OsStr) -> io::Result<File> {
    create_private_child(parent, name, false)
}

pub(super) fn create_private_directory(parent: &File, name: &std::ffi::OsStr) -> io::Result<File> {
    create_private_child(parent, name, true)
}

pub(super) fn delete_by_handle(file: &File) -> io::Result<()> {
    let mut delete = 1u8;
    // SAFETY: the one-byte FileDispositionInfo boolean remains live for the call.
    #[expect(
        unsafe_code,
        reason = "mark an opened Windows file for deletion by handle"
    )]
    let deleted = unsafe {
        set_file_information_by_handle(
            file.as_raw_handle() as Handle,
            FILE_DISPOSITION_INFO_CLASS,
            (&mut delete as *mut u8).cast(),
            std::mem::size_of::<u8>() as u32,
        )
    };
    if deleted == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(super) fn rename_child(
    source: &File,
    parent: &File,
    name: &std::ffi::OsStr,
    replace: bool,
) -> io::Result<()> {
    let wide = checked_component(name)?;
    let bytes = wide
        .len()
        .checked_mul(2)
        .filter(|n| *n <= u32::MAX as usize)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "rename target is too long"))?;
    let offset = std::mem::offset_of!(FileRenameInformation, file_name);
    let total = std::mem::size_of::<FileRenameInformation>()
        .checked_add(bytes)
        .filter(|n| *n <= u32::MAX as usize)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "rename record is too large"))?;
    let mut storage = vec![0usize; total.div_ceil(std::mem::size_of::<usize>())];
    let base = storage.as_mut_ptr().cast::<u8>();
    // SAFETY: storage is pointer-aligned, large enough, and fields are written
    // at repr(C) offsets before passing the record to NtSetInformationFile.
    #[expect(unsafe_code, reason = "construct the variable-length rename record")]
    unsafe {
        let record = base.cast::<FileRenameInformation>();
        (*record).replace_if_exists = u8::from(replace);
        (*record).root_directory = parent.as_raw_handle() as Handle;
        (*record).file_name_length = bytes as u32;
        ptr::copy_nonoverlapping(wide.as_ptr(), base.add(offset).cast::<u16>(), wide.len());
    }
    let mut status_block = IoStatusBlock {
        status: IoStatusValue { status: 0 },
        information: 0,
    };
    // SAFETY: source, parent, status block and variable-length record remain live.
    #[expect(unsafe_code, reason = "rename a handle into a pinned directory")]
    let status = unsafe {
        nt_set_information_file(
            source.as_raw_handle() as Handle,
            &mut status_block,
            base.cast(),
            total as u32,
            FILE_RENAME_INFORMATION_CLASS,
        )
    };
    if status < 0 {
        Err(nt_error(status))
    } else {
        Ok(())
    }
}

pub(super) fn rename_child_new(
    source: &File,
    parent: &File,
    name: &std::ffi::OsStr,
) -> io::Result<()> {
    rename_child(source, parent, name, false)
}

pub(super) fn close_file(file: File) -> io::Result<()> {
    use std::os::windows::io::IntoRawHandle;
    let handle = file.into_raw_handle() as Handle;
    // SAFETY: this function takes ownership and closes the handle exactly once.
    #[expect(unsafe_code, reason = "report CloseHandle failure for a consumed file")]
    let closed = unsafe { close_handle(handle) };
    if closed == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn verify_private_acl(handle: Handle, owner_sid: *mut c_void) -> io::Result<()> {
    let mut owner = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    // SAFETY: output pointers are valid; the result descriptor is freed below.
    #[expect(
        unsafe_code,
        reason = "verify the ACL actually applied to the new scratch file"
    )]
    let status = unsafe {
        get_security_info(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let descriptor = SecurityDescriptorHandle(descriptor);
    if owner.is_null() || dacl.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "scratch file lacks an owner or DACL",
        ));
    }
    // SAFETY: both SIDs are valid and live for this function call.
    #[expect(unsafe_code, reason = "compare the created object's owner SID")]
    let same_owner = unsafe { equal_sid(owner, owner_sid) };
    if same_owner == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "scratch file owner does not match the current user",
        ));
    }
    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: the descriptor came from GetSecurityInfo and control outputs are valid.
    #[expect(
        unsafe_code,
        reason = "verify the created DACL is protected from inheritance"
    )]
    let got_control =
        unsafe { get_security_descriptor_control(descriptor.0, &mut control, &mut revision) };
    if got_control == 0 || control & SE_DACL_PROTECTED == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "scratch file DACL is not protected from inheritance",
        ));
    }
    let mut present = 0;
    let mut queried_dacl = ptr::null_mut();
    let mut defaulted = 0;
    // SAFETY: the security descriptor is valid; all output pointers are live.
    #[expect(unsafe_code, reason = "inspect the actual scratch DACL")]
    let got_dacl = unsafe {
        get_security_descriptor_dacl(
            descriptor.0,
            &mut present,
            &mut queried_dacl,
            &mut defaulted,
        )
    };
    if got_dacl == 0 || present == 0 || queried_dacl.is_null() || defaulted != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "scratch file has no explicit DACL",
        ));
    }
    let mut size_info = AclSizeInformation {
        ace_count: 0,
        acl_bytes_in_use: 0,
        acl_bytes_free: 0,
    };
    // SAFETY: size_info has the documented ACL_SIZE_INFORMATION layout.
    #[expect(unsafe_code, reason = "count the entries in the actual scratch DACL")]
    let got_size = unsafe {
        get_acl_information(
            queried_dacl,
            (&mut size_info as *mut AclSizeInformation).cast(),
            std::mem::size_of::<AclSizeInformation>() as u32,
            ACL_SIZE_INFORMATION_CLASS,
        )
    };
    if got_size == 0
        || size_info.ace_count != 1
        || (size_info.acl_bytes_in_use as usize)
            < std::mem::size_of::<AclHeader>() + std::mem::size_of::<AceHeader>()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "scratch file DACL is not owner-only",
        ));
    }
    let mut ace_ptr = ptr::null_mut();
    // SAFETY: ACL count is exactly one and the ACL belongs to the live descriptor.
    #[expect(unsafe_code, reason = "read the single owner ACE")]
    let got_ace = unsafe { get_ace(queried_dacl, 0, &mut ace_ptr) };
    if got_ace == 0 || ace_ptr.is_null() {
        return Err(io::Error::last_os_error());
    }
    // `GetAclInformation` reported room for the header; GetAce returned the
    // sole ACE within this ACL. Read only its fixed-size header before checking
    // the declared ACE type and length.
    #[expect(unsafe_code, reason = "read the bounded fixed-size ACE header")]
    let ace_header = unsafe { &*ace_ptr.cast::<AceHeader>() };
    #[expect(unsafe_code, reason = "measure the verified owner SID in the ACE")]
    let owner_sid_length = unsafe { get_length_sid(owner_sid) } as usize;
    let expected_ace_length = std::mem::size_of::<AceHeader>()
        .checked_add(std::mem::size_of::<u32>())
        .and_then(|length| length.checked_add(owner_sid_length));
    if owner_sid_length == 0
        || ace_header.ace_type != FILE_ALL_ACCESS_ACE_TYPE
        || ace_header.ace_flags != 0
        || expected_ace_length != Some(ace_header.ace_size as usize)
        || size_info.acl_bytes_in_use as usize
            != std::mem::size_of::<AclHeader>() + ace_header.ace_size as usize
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "scratch DACL contains an unexpected ACE layout",
        ));
    }
    // The exact ACE length above bounds the fixed ACCESS_MASK and full SID;
    // inspect those fields only after validating the generic ACE header.
    #[expect(unsafe_code, reason = "read the validated access-allowed ACE")]
    let ace = unsafe { &*ace_ptr.cast::<AccessAllowedAce>() };
    if ace.mask != FILE_ALL_ACCESS {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "scratch DACL grants unexpected rights",
        ));
    }
    #[expect(unsafe_code, reason = "compare the now-bounded ACE SID bytes")]
    let ace_sid_bytes = unsafe {
        std::slice::from_raw_parts(
            ace_ptr
                .cast::<u8>()
                .add(std::mem::size_of::<AceHeader>() + std::mem::size_of::<u32>()),
            owner_sid_length,
        )
    };
    #[expect(unsafe_code, reason = "read the verified current-user SID bytes")]
    let owner_sid_bytes =
        unsafe { std::slice::from_raw_parts(owner_sid.cast::<u8>(), owner_sid_length) };
    if ace_sid_bytes != owner_sid_bytes {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "scratch DACL grants access to an unexpected SID",
        ));
    }
    Ok(())
}

fn nt_error(status: i32) -> io::Error {
    // SAFETY: RtlNtStatusToDosError is a pure conversion for any NTSTATUS value.
    #[expect(unsafe_code, reason = "convert NtCreateFile status to a Win32 error")]
    let code = unsafe { rtl_nt_status_to_dos_error(status) };
    io::Error::from_raw_os_error(code as i32)
}

fn final_path(handle: Handle) -> io::Result<std::path::PathBuf> {
    // SAFETY: zero-capacity call asks GetFinalPathNameByHandleW for required length.
    #[expect(
        unsafe_code,
        reason = "identify a pinned parent before following a local symlink target"
    )]
    let required = unsafe { get_final_path_name_by_handle_w(handle, ptr::null_mut(), 0, 0) };
    if required == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut path = vec![0u16; required as usize + 1];
    // SAFETY: `path` has required+1 UTF-16 elements for the returned path and NUL.
    #[expect(
        unsafe_code,
        reason = "identify a pinned parent before following a local symlink target"
    )]
    let length =
        unsafe { get_final_path_name_by_handle_w(handle, path.as_mut_ptr(), path.len() as u32, 0) };
    if length == 0 || length as usize >= path.len() {
        return Err(io::Error::last_os_error());
    }
    path.truncate(length as usize);
    Ok(std::path::PathBuf::from(std::ffi::OsString::from_wide(
        &path,
    )))
}

/// Create an owner-only, seekable scratch file below `directory`.
///
/// The caller receives the only open handle. The file is hidden, has a random
/// name with a protected DACL, denies competing opens, and is deleted after its
/// last duplicated handle closes. Windows resolves the supplied directory path;
/// its ancestors are trusted during that initial resolution. The final component
/// is opened without following a reparse point, then pinned before creation, so
/// later path retargets cannot redirect this file create.
pub fn scratch_file(directory: &Path) -> io::Result<File> {
    scratch_file_in(&open_directory(directory)?)
}

/// Create a private scratch file relative to an already pinned directory.
/// FILE_DELETE_ON_CLOSE is part of the exclusive create so the returned
/// file and its duplicates remain usable until the last handle closes.
pub fn scratch_file_in(directory: &File) -> io::Result<File> {
    check_scratch_parent(directory)?;
    let mut descriptor = SecurityDescriptorStorage::new()?;
    loop {
        let mut nonce = [0u8; 16];
        super::fill_random(&mut nonce)?;
        let name = format!(".zupt-scratch-{:032x}.tmp", u128::from_ne_bytes(nonce));
        let mut wide: Vec<u16> = name.encode_utf16().collect();
        let byte_length = wide
            .len()
            .checked_mul(std::mem::size_of::<u16>())
            .filter(|length| *length <= u16::MAX as usize)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "scratch name is too long")
            })?;
        let mut unicode = UnicodeString {
            length: byte_length as u16,
            maximum_length: byte_length as u16,
            buffer: wide.as_mut_ptr(),
        };
        let mut attributes = ObjectAttributes {
            length: std::mem::size_of::<ObjectAttributes>() as u32,
            root_directory: directory.as_raw_handle() as Handle,
            object_name: &mut unicode,
            attributes: OBJ_CASE_INSENSITIVE,
            security_descriptor: descriptor.as_ptr(),
            security_quality_of_service: ptr::null_mut(),
        };
        let mut io_status = IoStatusBlock {
            status: IoStatusValue { status: 0 },
            information: 0,
        };
        let mut handle = ptr::null_mut();
        // SAFETY: all pointer-backed buffers and the root directory handle remain
        // live for NtCreateFile. The single-component name is random; FILE_CREATE
        // never opens/truncates an existing entry, and the explicit DACL is applied
        // atomically at creation on the ACL-capable filesystem checked above.
        #[expect(
            unsafe_code,
            reason = "create an owner-only scratch file relative to a pinned directory"
        )]
        let status = unsafe {
            nt_create_file(
                &mut handle,
                FILE_ALL_ACCESS,
                &mut attributes,
                &mut io_status,
                ptr::null_mut(),
                FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_TEMPORARY,
                0,
                FILE_CREATE,
                FILE_NON_DIRECTORY_FILE
                    | FILE_SYNCHRONOUS_IO_NONALERT
                    | FILE_DELETE_ON_CLOSE
                    | FILE_OPEN_REPARSE_POINT,
                ptr::null_mut(),
                0,
            )
        };
        if status == STATUS_OBJECT_NAME_COLLISION {
            continue;
        }
        if status < 0 {
            return Err(nt_error(status));
        }
        if handle.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NtCreateFile returned no scratch file handle",
            ));
        }
        // SAFETY: ownership of a newly created synchronous file handle transfers to File.
        #[expect(unsafe_code, reason = "wrap the owned Windows scratch handle")]
        let file = unsafe { File::from_raw_handle(handle as RawHandle) };
        if io_status.information != FILE_CREATED {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NtCreateFile did not report a newly created scratch file",
            ));
        }
        verify_private_acl(handle, descriptor.owner())?;
        return Ok(file);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};

    #[test]
    fn scratch_file_is_private_seekable_and_deleted_after_last_duplicate() -> io::Result<()> {
        let directory = open_directory(&std::env::temp_dir())?;
        let mut file = scratch_file_in(&directory)?;
        let path = final_path(file.as_raw_handle() as Handle)?;
        assert_eq!(
            scratch_file_in(&file).unwrap_err().kind(),
            io::ErrorKind::InvalidInput,
            "a regular handle cannot be a scratch parent"
        );
        file.write_all(b"private scratch payload")?;
        file.flush()?;
        file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"private scratch payload");

        let mut duplicate = file.try_clone()?;
        verify_private_acl(file.as_raw_handle() as Handle, current_user_sid()?.as_ptr())?;
        assert!(
            File::open(&path).is_err(),
            "exclusive share mode must deny a competing open"
        );
        drop(file);
        assert!(
            File::open(&path).is_err(),
            "duplicate handle keeps the file pending deletion"
        );
        duplicate.seek(SeekFrom::Start(0))?;
        let mut duplicate_bytes = Vec::new();
        duplicate.read_to_end(&mut duplicate_bytes)?;
        assert_eq!(duplicate_bytes, b"private scratch payload");
        drop(duplicate);
        match std::fs::symlink_metadata(&path) {
            Err(error) => assert_eq!(
                error.kind(),
                io::ErrorKind::NotFound,
                "last handle close should make the scratch path absent"
            ),
            Ok(_) => panic!("last handle close must remove the scratch file"),
        }
        Ok(())
    }

    #[test]
    fn scratch_name_contains_no_payload_or_caller_text() -> io::Result<()> {
        let file = scratch_file(&std::env::temp_dir())?;
        let path = final_path(file.as_raw_handle() as Handle)?;
        let leaf = path
            .file_name()
            .expect("scratch file has a leaf")
            .to_string_lossy();
        assert!(leaf.starts_with(".zupt-scratch-"));
        assert!(leaf.ends_with(".tmp"));
        assert_eq!(leaf.len(), ".zupt-scratch-".len() + 32 + ".tmp".len());
        assert!(!leaf.contains("plaintext"));
        Ok(())
    }
}
