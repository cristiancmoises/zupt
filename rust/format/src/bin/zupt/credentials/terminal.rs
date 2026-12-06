// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{duplicate, invalid, read_line};
use ctutils::CtEq;
use libc::{c_int, STDIN_FILENO};
use std::{
    fs::File,
    io::{self, Read, Write},
    mem,
    os::fd::AsRawFd,
    ptr,
    sync::atomic::{AtomicI32, Ordering},
};
use zeroize::Zeroizing;

const SIGNALS: [c_int; 4] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];
// The CLI resolves credentials synchronously, before starting any workers.
static INTERRUPTED: AtomicI32 = AtomicI32::new(0);

extern "C" fn interrupt(signal: c_int) {
    INTERRUPTED.store(signal, Ordering::Relaxed);
}

fn syscall(mut op: impl FnMut() -> c_int) -> io::Result<c_int> {
    loop {
        let value = op();
        if value >= 0 {
            return Ok(value);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

// pthread_sigmask returns the error number directly, without setting errno.
fn signal_mask(
    how: c_int,
    mask: &libc::sigset_t,
    previous: Option<&mut libc::sigset_t>,
) -> io::Result<()> {
    let old = previous.map_or(ptr::null_mut(), ptr::from_mut);
    // SAFETY: mask and the optional output have the required lifetimes and types.
    let error = unsafe { libc::pthread_sigmask(how, mask, old) };
    if error == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(error))
    }
}

// File::write_all reports EBADF, including read-only stderr. Keep a full pipe
// from blocking with echo disabled and the interruption signals masked. The
// duplicate shares its status flags with the caller, so restore them after
// each short, unbuffered write, including error paths.
fn write_prompt(output: &mut File, bytes: &[u8]) -> io::Result<()> {
    let fd = output.as_raw_fd();
    // SAFETY: output owns fd for the duration of these calls.
    let flags = syscall(|| unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
    if flags & libc::O_NONBLOCK != 0 {
        return output.write_all(bytes);
    }
    syscall(|| unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
    let written = output.write_all(bytes);
    let restored = syscall(|| unsafe { libc::fcntl(fd, libc::F_SETFL, flags) });
    written.and(restored.map(|_| ()))
}

struct Terminal {
    attributes: libc::termios,
    flags: c_int,
    old_mask: libc::sigset_t,
    previous: Vec<(c_int, libc::sigaction)>,
    restore_attributes: bool,
    restore_flags: bool,
    mask_active: bool,
}

impl Terminal {
    fn enter() -> io::Result<Self> {
        // SAFETY: these libc structures consist of C integers, arrays and nullable pointers.
        // tcgetattr and pthread_sigmask initialize their outputs before use.
        let (mut attributes, mut old_mask, mut temporary): (
            libc::termios,
            libc::sigset_t,
            libc::sigaction,
        ) = unsafe { mem::zeroed() };
        // SAFETY: stdin is a descriptor number, validated by the kernel in each call.
        if unsafe { libc::isatty(STDIN_FILENO) } != 1 {
            return Err(invalid("password prompt requires a terminal."));
        }
        syscall(|| unsafe { libc::tcgetattr(STDIN_FILENO, &mut attributes) })?;
        let flags = syscall(|| unsafe { libc::fcntl(STDIN_FILENO, libc::F_GETFL) })?;
        syscall(|| unsafe { libc::sigemptyset(&mut temporary.sa_mask) })?;
        for signal in SIGNALS {
            syscall(|| unsafe { libc::sigaddset(&mut temporary.sa_mask, signal) })?;
        }
        temporary.sa_sigaction = interrupt as *const () as libc::sighandler_t;
        let previous = Vec::with_capacity(SIGNALS.len());
        signal_mask(libc::SIG_BLOCK, &temporary.sa_mask, Some(&mut old_mask))?;
        let mut terminal = Self {
            attributes,
            flags,
            old_mask,
            previous,
            restore_attributes: false,
            restore_flags: false,
            mask_active: true,
        };
        INTERRUPTED.store(0, Ordering::Relaxed);
        for signal in SIGNALS {
            // SAFETY: sigaction writes the previous disposition on success.
            let mut old = unsafe { mem::zeroed() };
            syscall(|| unsafe { libc::sigaction(signal, &temporary, &mut old) })?;
            terminal.previous.push((signal, old));
        }
        // A terminal-generated signal may flush input between pselect and read.
        // Set nonblocking first so this cannot strand the reader with signals masked.
        terminal.restore_flags = true;
        syscall(|| unsafe { libc::fcntl(STDIN_FILENO, libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
        let mut hidden = attributes;
        hidden.c_lflag &= !(libc::ECHO | libc::ECHONL);
        terminal.restore_attributes = true;
        syscall(|| unsafe { libc::tcsetattr(STDIN_FILENO, libc::TCSANOW, &hidden) })?;
        // A successful tcsetattr can apply only some requested changes. Verify
        // the effective settings before asking the user to type a secret.
        syscall(|| unsafe { libc::tcgetattr(STDIN_FILENO, &mut hidden) })?;
        if hidden.c_lflag & (libc::ECHO | libc::ECHONL) != 0 {
            return Err(io::Error::other("terminal echo could not be disabled"));
        }
        Ok(terminal)
    }

    fn ask(&mut self, output: &mut File, message: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        write_prompt(output, message)?;
        let result = read_line(self, true);
        write_prompt(output, b"\n")?;
        result
    }

    fn restore(&mut self) -> io::Result<()> {
        if !self.mask_active {
            return Ok(());
        }
        // Always attempt every restoration, even after an earlier syscall fails.
        let mut status = Ok(());
        if self.restore_flags {
            status = syscall(|| unsafe { libc::fcntl(STDIN_FILENO, libc::F_SETFL, self.flags) })
                .map(|_| ());
        }
        if self.restore_attributes {
            let attr = syscall(|| unsafe {
                libc::tcsetattr(STDIN_FILENO, libc::TCSANOW, &self.attributes)
            });
            status = status.and(attr.map(|_| ()));
        }
        while let Some((signal, old)) = self.previous.pop() {
            let action = syscall(|| unsafe { libc::sigaction(signal, &old, ptr::null_mut()) });
            status = status.and(action.map(|_| ()));
        }
        self.mask_active = false;
        let mask = signal_mask(libc::SIG_SETMASK, &self.old_mask, None);
        status.and(mask)
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

impl Read for Terminal {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if INTERRUPTED.load(Ordering::Relaxed) != 0 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            // SAFETY: fd 0 is in fd_set range. pselect initializes the ready set
            // in place and temporarily switches to the caller's signal mask.
            let ready = unsafe {
                let mut set = mem::zeroed();
                libc::FD_ZERO(&mut set);
                libc::FD_SET(STDIN_FILENO, &mut set);
                libc::pselect(
                    STDIN_FILENO + 1,
                    &mut set,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null(),
                    &self.old_mask,
                )
            };
            if ready < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if ready == 0 || INTERRUPTED.load(Ordering::Relaxed) != 0 {
                continue;
            }
            // SAFETY: out is initialized and writable for its entire length.
            let count = unsafe { libc::read(STDIN_FILENO, out.as_mut_ptr().cast(), out.len()) };
            if count >= 0 {
                return Ok(count as usize);
            }
            let e = io::Error::last_os_error();
            if !matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                return Err(e);
            }
        }
    }
}

pub(super) fn prompt(confirm: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut terminal = Terminal::enter()?;
    let mut output = duplicate(libc::STDERR_FILENO)?;
    let mut result = (|| {
        let password = terminal.ask(&mut output, b"Password: ")?;
        if confirm {
            let confirmation = terminal.ask(&mut output, b"Confirm:  ")?;
            if !bool::from(password.as_slice().ct_eq(confirmation.as_slice())) {
                return Err(invalid("Passwords do not match."));
            }
        }
        Ok(password)
    })();
    let signal = INTERRUPTED.load(Ordering::Relaxed);
    if signal != 0 {
        result = Err(io::ErrorKind::Interrupted.into());
    }
    let restored = terminal.restore();
    // Even if a restoration syscall failed, honor the captured signal after
    // attempting all restoration. A caller's handler can choose to return.
    // SAFETY: the handler only records one of the known SIGNALS.
    if signal != 0 && unsafe { libc::raise(signal) } != 0 {
        return Err(io::Error::other(
            "could not re-deliver password prompt signal",
        ));
    }
    restored?;
    result
}
