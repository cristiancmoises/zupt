#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Cristian Cezar Moisés
# A signal received while a password is read must not leave terminal echo off.

set -Eeuo pipefail

bin=${1:-./zupt}
if [[ ! -x $bin ]]; then
    printf 'FAIL: ZUPT binary is not executable: %s\n' "$bin" >&2
    exit 1
fi
case $(uname -s) in
    MINGW*|MSYS*|CYGWIN*)
        printf '%s\n' \
            'SKIP: POSIX pseudo-terminal signal restoration test is unavailable on Windows'
        exit 0
        ;;
esac
if ! command -v python3 >/dev/null 2>&1; then
    printf 'SKIP: password-prompt signal test needs python3 with pty support\n'
    exit 0
fi

bin=$(cd "$(dirname "$bin")" && pwd -P)/$(basename "$bin")
python3 - "$bin" <<'PY'
import os
import contextlib
import fcntl
import pty
import select
import signal
import shlex
import struct
import subprocess
import tempfile
import termios
import time
import sys

binary = sys.argv[1]
prompt_signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)


def drain(master, transcript):
    while select.select([master], [], [], 0)[0]:
        transcript.extend(os.read(master, 4096))


def wait_output(process, master, transcript, expected):
    deadline = time.monotonic() + 10
    while expected not in transcript and time.monotonic() < deadline:
        readable, _, _ = select.select([master], [], [], 0.1)
        if readable:
            transcript.extend(os.read(master, 4096))
        if process.poll() is not None:
            break
    if expected not in transcript:
        raise SystemExit(f"password prompt was not reached: {expected!r}")


def wait_prompt(process, master, transcript):
    wait_output(process, master, transcript, b"Password:")


def assert_terminal_flags(slave, expected, context):
    restored = fcntl.fcntl(slave, fcntl.F_GETFL)
    if restored != expected:
        raise SystemExit(
            f"terminal descriptor flags were not restored after {context}: "
            f"expected={expected:#x} actual={restored:#x} xor={expected ^ restored:#x}")


def dynamic_elf(path):
    # LD_PRELOAD cannot exercise a statically linked CLI. Do not skip its
    # ordinary PTY tests below: static builds need the same echo restoration.
    with open(path, "rb") as stream:
        header = stream.read(64)
        if header[:4] != b"\x7fELF" or header[4] not in (1, 2):
            raise SystemExit("cannot identify Linux CLI ELF linkage")
        endian = "<" if header[5] == 1 else ">"
        if header[4] == 2:
            offset = struct.unpack_from(endian + "Q", header, 32)[0]
            size, count = struct.unpack_from(endian + "HH", header, 54)
        else:
            offset = struct.unpack_from(endian + "I", header, 28)[0]
            size, count = struct.unpack_from(endian + "HH", header, 42)
        for index in range(count):
            stream.seek(offset + index * size)
            if struct.unpack(endian + "I", stream.read(4))[0] == 3:
                return True
    return False


with tempfile.TemporaryDirectory(prefix="zupt-password-signal-") as work:
    source = os.path.join(work, "input.txt")
    archive = os.path.join(work, "interrupted.zupt")
    with open(source, "w", encoding="utf-8") as stream:
        stream.write("terminal restoration regression\n")

    @contextlib.contextmanager
    def child(shim=None, mode="echo", number=signal.SIGINT, controlling=False):
        master, slave = pty.openpty()
        before_write = fcntl.fcntl(slave, fcntl.F_GETFL)
        # Darwin exposes a sticky FWASWRITTEN status bit after a successful
        # write. Prime this shared stdin/stdout/stderr description before its
        # baseline; F_SETFL cannot undo kernel write history. Keep the complete
        # flag comparison below, including O_NONBLOCK and every caller flag.
        if os.write(slave, b"\n") != 1:
            raise SystemExit("cannot prime the synthetic terminal descriptor")
        if not select.select([master], [], [], 2)[0]:
            raise SystemExit("synthetic terminal priming output was not readable")
        drain(master, bytearray())
        initial = (termios.tcgetattr(slave), fcntl.fcntl(slave, fcntl.F_GETFL))
        print(f"PTY parent write flags: before={before_write:#x} "
              f"after={initial[1]:#x} xor={before_write ^ initial[1]:#x}")
        event_read, event_write = os.pipe()
        ack_read, ack_write = os.pipe()
        environment = os.environ.copy()
        inherited = ()
        if shim:
            environment["LD_PRELOAD"] = shim
            environment["ZUPT_TEST_EVENT_FD"] = str(event_write)
            environment["ZUPT_TEST_ACK_FD"] = str(ack_read)
            environment["ZUPT_TEST_MODE"] = mode
            environment["ZUPT_TEST_SIGNAL"] = str(number)
            inherited = (event_write, ack_read)
        def prepare_child():
            # The assertions below require default, unblocked signals. Build
            # runners may ignore or block signals; exec preserves that state.
            for handled in prompt_signals:
                signal.signal(handled, signal.SIG_DFL)
            signal.pthread_sigmask(signal.SIG_UNBLOCK, prompt_signals)
            if controlling:
                os.setsid()
                fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

        process = subprocess.Popen(
            [binary, "compress", "--password-prompt", archive, source],
            stdin=slave, stdout=slave, stderr=slave, env=environment,
            close_fds=True, pass_fds=inherited,
            cwd=work, preexec_fn=prepare_child,
        )
        os.close(event_write)
        os.close(ack_read)
        try:
            yield process, master, slave, initial, event_read, ack_write
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            for descriptor in (master, slave, event_read, ack_write):
                os.close(descriptor)

    def assert_interrupted(process, slave, initial, number):
        name = signal.Signals(number).name
        try:
            status = process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            raise SystemExit(f"password prompt hung after {name}")
        if status != -number:
            raise SystemExit(f"password prompt did not re-raise {name}: {status}")
        restored = termios.tcgetattr(slave)
        if restored != initial[0]:
            raise SystemExit(f"terminal state was not restored after {name}")
        assert_terminal_flags(slave, initial[1], name)
        if not (restored[3] & termios.ECHO):
            raise SystemExit("terminal echo is disabled after interrupted prompt")
        if os.path.exists(archive):
            raise SystemExit("interrupted password prompt left an archive")

    # Exercise the fixture under both inherited states rather than accepting
    # an ordinary exit or a timeout as signal termination.
    for inherited_state in ("ignored", "blocked"):
        previous_actions = {number: signal.getsignal(number) for number in prompt_signals}
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, [])
        try:
            if inherited_state == "ignored":
                for number in prompt_signals:
                    signal.signal(number, signal.SIG_IGN)
            else:
                signal.pthread_sigmask(signal.SIG_BLOCK, prompt_signals)
            for number in prompt_signals:
                with child() as (process, master, slave, initial, event, ack):
                    transcript = bytearray()
                    wait_prompt(process, master, transcript)
                    process.send_signal(number)
                    assert_interrupted(process, slave, initial, number)
                print(f"password prompt {signal.Signals(number).name} "
                      f"child setup from {inherited_state} signals: PASS")
        finally:
            for number, action in previous_actions.items():
                signal.signal(number, action)
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)

    shim = None
    if sys.platform != "linux":
        print("SKIP: deterministic LD_PRELOAD prompt ordering/interruption tests need Linux")
    elif not dynamic_elf(binary):
        print("SKIP: deterministic LD_PRELOAD prompt ordering/interruption tests need a dynamic CLI")
    else:
        shim_source = os.path.join(work, "prompt_shim.rs")
        shim = os.path.join(work, "prompt_shim.so")
        with open(shim_source, "w", encoding="utf-8") as stream:
            stream.write(r"""
// SPDX-License-Identifier: AGPL-3.0-or-later
// LD_PRELOAD interposer: pauses the CLI at exact prompt transitions.
use std::ffi::{c_char, c_int, c_void, CStr};
use std::mem::transmute;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

extern "C" {
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn getenv(name: *const c_char) -> *const c_char;
    fn atoi(text: *const c_char) -> c_int;
    fn raise(signal: c_int) -> c_int;
    fn _exit(status: c_int) -> !;
    fn write(fd: c_int, buffer: *const c_void, count: usize) -> isize;
    fn __errno_location() -> *mut c_int;
    static stdin: *mut c_void;
}

const RTLD_NEXT: *mut c_void = -1isize as *mut c_void;
const EINTR: c_int = 4;
const ECHO: u32 = 0o10;

static REAL_READ: AtomicUsize = AtomicUsize::new(0);
static REAL_TCSETATTR: AtomicUsize = AtomicUsize::new(0);
static REAL_FGETS: AtomicUsize = AtomicUsize::new(0);
static REAL_PSELECT: AtomicUsize = AtomicUsize::new(0);
static ECHO_PAUSED: AtomicBool = AtomicBool::new(false);
static FGETS_PAUSED: AtomicBool = AtomicBool::new(false);
static PSELECT_PAUSED: AtomicBool = AtomicBool::new(false);
static READ_PAUSED: AtomicBool = AtomicBool::new(false);

unsafe fn next(name: &[u8], cache: &AtomicUsize, code: c_int) -> usize {
    let mut function = cache.load(Relaxed);
    if function == 0 {
        function = dlsym(RTLD_NEXT, name.as_ptr().cast()) as usize;
        if function == 0 {
            _exit(code);
        }
        cache.store(function, Relaxed);
    }
    function
}

unsafe fn testing(mode: &[u8]) -> bool {
    let selected = getenv(b"ZUPT_TEST_MODE\0".as_ptr().cast());
    !selected.is_null() && CStr::from_ptr(selected).to_bytes() == mode
}

unsafe fn number(name: &[u8], code: c_int) -> c_int {
    let value = getenv(name.as_ptr().cast());
    if value.is_null() {
        _exit(code);
    }
    atoi(value)
}

unsafe fn real_read(fd: c_int, buffer: *mut c_void, count: usize) -> isize {
    let function: unsafe extern "C" fn(c_int, *mut c_void, usize) -> isize =
        transmute(next(b"read\0", &REAL_READ, 127));
    function(fd, buffer, count)
}

unsafe fn handshake(mut byte: u8) {
    let event = number(b"ZUPT_TEST_EVENT_FD\0", 121);
    let ack = number(b"ZUPT_TEST_ACK_FD\0", 121);
    loop {
        let result = write(event, (&byte as *const u8).cast(), 1);
        if result < 0 && *__errno_location() == EINTR {
            continue;
        }
        if result != 1 {
            _exit(122);
        }
        break;
    }
    loop {
        let result = real_read(ack, (&mut byte as *mut u8).cast(), 1);
        if result < 0 && *__errno_location() == EINTR {
            continue;
        }
        if result != 1 {
            _exit(123);
        }
        break;
    }
}

// Deliver synchronously after the caller's signal-flag check but before the
// blocking read starts. No scheduler timing is involved.
unsafe fn interrupt() {
    if raise(number(b"ZUPT_TEST_SIGNAL\0", 125)) != 0 {
        _exit(125);
    }
}

#[no_mangle]
pub unsafe extern "C" fn tcsetattr(fd: c_int, action: c_int, attributes: *const u32) -> c_int {
    let function: unsafe extern "C" fn(c_int, c_int, *const u32) -> c_int =
        transmute(next(b"tcsetattr\0", &REAL_TCSETATTR, 120));
    // c_lflag is the fourth tcflag_t of struct termios.
    if testing(b"echo") && !ECHO_PAUSED.load(Relaxed) && fd == 0 && *attributes.add(3) & ECHO == 0 {
        ECHO_PAUSED.store(true, Relaxed);
        handshake(b'E');
    }
    function(fd, action, attributes)
}

#[no_mangle]
pub unsafe extern "C" fn fgets(buffer: *mut c_char, capacity: c_int, stream: *mut c_void) -> *mut c_char {
    let function: unsafe extern "C" fn(*mut c_char, c_int, *mut c_void) -> *mut c_char =
        transmute(next(b"fgets\0", &REAL_FGETS, 124));
    if testing(b"read") && !FGETS_PAUSED.load(Relaxed) && stream == stdin {
        FGETS_PAUSED.store(true, Relaxed);
        handshake(b'R');
        interrupt();
    }
    function(buffer, capacity, stream)
}

#[no_mangle]
pub unsafe extern "C" fn pselect(
    count: c_int,
    readable: *mut u64,
    writable: *mut c_void,
    exceptional: *mut c_void,
    timeout: *const c_void,
    mask: *const c_void,
) -> c_int {
    let function: unsafe extern "C" fn(c_int, *mut u64, *mut c_void, *mut c_void, *const c_void, *const c_void) -> c_int =
        transmute(next(b"pselect\0", &REAL_PSELECT, 126));
    // FD_ISSET(STDIN_FILENO): bit 0 of the first fd_set word.
    if testing(b"read") && !PSELECT_PAUSED.load(Relaxed) && !readable.is_null() && *readable & 1 != 0 {
        PSELECT_PAUSED.store(true, Relaxed);
        handshake(b'R');
        interrupt();
    }
    function(count, readable, writable, exceptional, timeout, mask)
}

#[no_mangle]
pub unsafe extern "C" fn read(fd: c_int, buffer: *mut c_void, count: usize) -> isize {
    if testing(b"flush") && !READ_PAUSED.load(Relaxed) && fd == 0 {
        READ_PAUSED.store(true, Relaxed);
        handshake(b'F');
    }
    real_read(fd, buffer, count)
}
""")
        subprocess.run(shlex.split(os.environ.get("RUSTC", "rustc")) +
                       ["--edition", "2021", "--crate-type", "cdylib", "-C", "opt-level=1",
                        "-D", "warnings", shim_source, "-o", shim], check=True)
        with child(shim) as (process, master, slave, initial, event, ack):
            if not select.select([event], [], [], 10)[0] or os.read(event, 1) != b"E":
                raise SystemExit("echo-disable interposer handshake was not reached")
            transcript = bytearray()
            drain(master, transcript)
            if b"Password:" in transcript:
                raise SystemExit("password prompt was displayed before echo was disabled")
            if not (termios.tcgetattr(slave)[3] & termios.ECHO):
                raise SystemExit("echo-disable handshake did not pause before the transition")
            os.write(ack, b"A")
            wait_prompt(process, master, transcript)
            if termios.tcgetattr(slave)[3] & termios.ECHO:
                raise SystemExit("terminal echo was not disabled during prompt")
            process.send_signal(signal.SIGINT)
            assert_interrupted(process, slave, initial, signal.SIGINT)
        print("password prompt echo-disable ordering: PASS")

        for number in prompt_signals:
            with child(shim, "read", number) as (process, master, slave, initial, event, ack):
                if not select.select([event], [], [], 10)[0] or os.read(event, 1) != b"R":
                    raise SystemExit("blocking-input interposer handshake was not reached")
                transcript = bytearray()
                wait_prompt(process, master, transcript)
                os.write(ack, b"A")
                assert_interrupted(process, slave, initial, number)
            print(f"password prompt {signal.Signals(number).name} input-entry interruption: PASS")

        for number, control in ((signal.SIGINT, termios.VINTR),
                                (signal.SIGQUIT, termios.VQUIT)):
            with child(shim, "flush", number, controlling=True) as (process, master, slave, initial, event, ack):
                transcript = bytearray()
                wait_prompt(process, master, transcript)
                os.write(master, b"queued-input\n")
                if not select.select([event], [], [], 10)[0] or os.read(event, 1) != b"F":
                    raise SystemExit("ready-input read handshake was not reached")
                os.write(master, initial[0][6][control])
                # Wait for the actual terminal signal to be pending. Its input
                # flush has then happened; elapsed time is not the handshake.
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    with open(f"/proc/{process.pid}/status", encoding="utf-8") as stream:
                        pending = [int(line.split()[1], 16) for line in stream
                                   if line.startswith(("SigPnd:", "ShdPnd:"))]
                    if any(mask & (1 << (number - 1)) for mask in pending):
                        break
                    select.select([], [], [], 0.01)
                else:
                    raise SystemExit("terminal input signal did not become pending")
                os.write(ack, b"A")
                assert_interrupted(process, slave, initial, number)
            print(f"password prompt {signal.Signals(number).name} terminal input-flush interruption: PASS")

    # These are the original real PTY guard, extended to every handled signal.
    # They run even when LD_PRELOAD is unavailable (including musl static CLIs).
    for number in prompt_signals:
        with child() as (process, master, slave, initial, event, ack):
            transcript = bytearray()
            wait_prompt(process, master, transcript)
            if termios.tcgetattr(slave)[3] & termios.ECHO:
                raise SystemExit("terminal echo was not disabled during prompt")
            process.send_signal(number)
            assert_interrupted(process, slave, initial, number)
        print(f"password prompt {signal.Signals(number).name} restoration: PASS")

    for password, prequeue in ((b"Prompt-Roundtrip-2026!", False),
                              (b"B" * 250, False), (b"C" * 255, True)):
        archive = os.path.join(work, f"roundtrip-{len(password)}.zupt")
        with child() as (process, master, slave, initial, event, ack):
            transcript = bytearray()
            wait_prompt(process, master, transcript)
            os.write(master, (password + b"\n") * (2 if prequeue else 1))
            wait_output(process, master, transcript, b"Confirm:")
            if not prequeue:
                if termios.tcgetattr(slave)[3] & termios.ECHO:
                    raise SystemExit("terminal echo was not disabled during confirmation")
                os.write(master, password + b"\n")
            if process.wait(timeout=30) != 0:
                raise SystemExit("interactive password compression failed")
            drain(master, transcript)
            if password in transcript:
                raise SystemExit("interactive password was echoed to the terminal")
            if termios.tcgetattr(slave) != initial[0]:
                raise SystemExit("terminal state was not restored after successful prompts")
            assert_terminal_flags(slave, initial[1], "successful prompts")
            password_file = os.path.join(work, "roundtrip-password")
            with open(password_file, "wb") as stream:
                stream.write(password + b"\n")
            result = subprocess.run([binary, "test", "--pass-file", password_file, archive],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            if result.returncode != 0:
                raise SystemExit("interactive archive password validation failed")
        print(f"password prompt {len(password)}-byte hidden input and confirmation: PASS")

    for length in (0, 256):
        archive = os.path.join(work, f"rejected-{length}.zupt")
        with child() as (process, master, slave, initial, event, ack):
            transcript = bytearray()
            wait_prompt(process, master, transcript)
            os.write(master, b"D" * length + b"\n")
            if process.wait(timeout=10) != 1 or os.path.exists(archive):
                raise SystemExit(f"{length}-byte interactive password was not rejected")
            if termios.tcgetattr(slave) != initial[0]:
                raise SystemExit("terminal state was not restored after rejected input")
            assert_terminal_flags(slave, initial[1], "rejected input")
        print(f"password prompt {length}-byte input rejection: PASS")
PY
