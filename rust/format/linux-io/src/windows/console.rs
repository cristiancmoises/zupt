// SPDX-License-Identifier: AGPL-3.0-or-later
//! Windows console input and checked duplication of inherited CRT descriptors.
use crate::{file_identity, FileIdentity};
use std::{
    ffi::c_void,
    fs::File,
    io,
    os::windows::io::{AsRawHandle, BorrowedHandle, RawHandle},
    ptr,
};

type InvalidParameterHandler =
    Option<unsafe extern "C" fn(*const u16, *const u16, *const u16, u32, usize)>;

#[expect(
    unsafe_code,
    reason = "the Windows C runtime owns inherited descriptors and no-echo console input"
)]
unsafe extern "C" {
    #[link_name = "_set_thread_local_invalid_parameter_handler"]
    fn set_thread_invalid_parameter_handler(
        handler: InvalidParameterHandler,
    ) -> InvalidParameterHandler;
    #[link_name = "_getch"]
    fn getch() -> i32;
}

#[link(name = "kernel32")]
#[expect(
    unsafe_code,
    reason = "query the type and console mode of a borrowed Windows handle"
)]
unsafe extern "system" {
    #[link_name = "GetStdHandle"]
    fn get_std_handle(which: u32) -> *mut c_void;
    #[link_name = "GetConsoleMode"]
    fn get_console_mode(handle: *mut c_void, mode: *mut u32) -> i32;
    #[link_name = "GetFileType"]
    fn get_file_type(handle: *mut c_void) -> u32;
}

extern "C" fn invalid_descriptor(_: *const u16, _: *const u16, _: *const u16, _: u32, _: usize) {}

/// Duplicate an inherited descriptor, retaining ownership of the caller's CRT slot.
pub fn duplicate_fd(fd: i32) -> io::Result<File> {
    // An invalid user-supplied descriptor makes _dup invoke its invalid-
    // parameter handler. Scope recoverable EBADF handling to this thread and
    // this single CRT operation. Never install a process-wide handler.
    #[expect(
        unsafe_code,
        reason = "temporarily handle invalid CRT descriptors and restore the calling thread's handler"
    )]
    let copy = unsafe {
        let previous = set_thread_invalid_parameter_handler(Some(invalid_descriptor));
        let copy = libc::dup(fd);
        set_thread_invalid_parameter_handler(previous);
        copy
    };
    if copy < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot duplicate --pass-fd descriptor",
        ));
    }

    // SAFETY: _dup allocated a fresh CRT descriptor, which remains open until
    // after the native handle has been duplicated into a separate Rust owner.
    #[expect(
        unsafe_code,
        reason = "obtain and duplicate a live CRT-owned Windows handle"
    )]
    let result = unsafe {
        let handle = libc::get_osfhandle(copy);
        if matches!(handle, -2..=0) {
            Err(io::Error::other(
                "password descriptor has no Windows handle",
            ))
        } else {
            BorrowedHandle::borrow_raw(handle as RawHandle)
                .try_clone_to_owned()
                .map(File::from)
        }
    };
    #[expect(unsafe_code, reason = "close only the temporary duplicate CRT slot")]
    if unsafe { libc::close(copy) } != 0 {
        return Err(io::Error::other(
            "cannot close duplicate password descriptor",
        ));
    }
    result
}

/// A pipe or console used for password input has no filesystem alias to guard.
pub fn credential_identity(file: &File) -> io::Result<Option<FileIdentity>> {
    #[expect(
        unsafe_code,
        reason = "inspect the live borrowed handle without opening any path"
    )]
    match unsafe { get_file_type(file.as_raw_handle()) } {
        1 => file_identity(file).map(Some),
        2 | 3 => Ok(None),
        _ => Err(io::Error::other("unsupported password descriptor type")),
    }
}

pub struct Console(());

impl Console {
    pub fn standard_input() -> io::Result<Self> {
        let mut mode = 0;
        // SAFETY: STD_INPUT_HANDLE is a process-owned handle, and mode is a
        // live writable DWORD for GetConsoleMode. The handle is never closed.
        #[expect(
            unsafe_code,
            reason = "require a real console before inviting password input"
        )]
        let available = unsafe {
            let handle = get_std_handle(-10i32 as u32);
            !handle.is_null()
                && handle != ptr::without_provenance_mut(usize::MAX)
                && get_file_type(handle) == 2
                && get_console_mode(handle, &mut mode) != 0
        };
        if available {
            Ok(Self(()))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "password prompt requires a terminal.",
            ))
        }
    }

    pub fn read_hidden(&mut self) -> io::Result<u8> {
        // _getch reads one narrow character without enabling terminal echo.
        #[expect(
            unsafe_code,
            reason = "read a single non-echoed console character using the Windows CRT"
        )]
        let value = unsafe { getch() };
        u8::try_from(value).map_err(|_| io::Error::other("cannot read console password"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn invalid_crt_descriptor_is_an_error_and_pipe_ownership_is_preserved() -> io::Result<()> {
        assert!(duplicate_fd(i32::MAX).is_err());
        let mut fds = [-1; 2];
        #[expect(
            unsafe_code,
            reason = "the CRT initializes two owned pipe descriptors for this test"
        )]
        if unsafe { libc::pipe(fds.as_mut_ptr(), 256, libc::O_BINARY) } != 0 {
            return Err(io::Error::other("pipe creation failed"));
        }
        struct Slot(i32);
        impl Drop for Slot {
            fn drop(&mut self) {
                #[expect(unsafe_code, reason = "close the test's owned CRT descriptor")]
                unsafe {
                    libc::close(self.0);
                }
            }
        }
        let reader = Slot(fds[0]);
        let writer = Slot(fds[1]);
        let data = b"ab";
        #[expect(
            unsafe_code,
            reason = "write two bytes from a live array to the test pipe"
        )]
        let written = unsafe { libc::write(writer.0, data.as_ptr().cast(), 2) };
        assert_eq!(written, 2);
        drop(writer);
        let mut first = duplicate_fd(reader.0)?;
        assert_eq!(credential_identity(&first)?, None);
        let mut byte = [0u8];
        first.read_exact(&mut byte)?;
        assert_eq!(byte, [b'a']);
        drop(first);
        let mut second = duplicate_fd(reader.0)?;
        second.read_exact(&mut byte)?;
        assert_eq!(byte, [b'b']);
        Ok(())
    }
}
