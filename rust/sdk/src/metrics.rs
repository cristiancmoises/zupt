// SPDX-License-Identifier: AGPL-3.0-or-later
//! Process-wide counters from the historical full SDK `zuptsdk_metrics.h`.
//!
//! Behaviour follows the 2.0.3 runtime: no SDK operation records metrics
//! implicitly; callers feed them through `zuptsdk__metrics_record`.
use super::*;
use std::sync::{
    atomic::{AtomicU64, Ordering::Relaxed},
    Mutex,
};

const FIELDS: usize = 14;
const ENCRYPT_FAILURES: usize = 6;
const DECRYPT_FAILURES: usize = 7;
const MAC_FAILURES: usize = 8;
const COMMITMENT_FAILURES: usize = 9;
const FAULT_DETECTIONS: usize = 10;
const BYTES_ENCRYPTED: usize = 11;
const BYTES_DECRYPTED: usize = 12;
const TOTAL_LATENCY: usize = 13;
/// Operation names counted by the first six fields, in struct order.
const OPERATIONS: [&[u8]; 6] = [
    b"encrypt_pq",
    b"decrypt_pq",
    b"encrypt_password",
    b"decrypt_password",
    b"encrypt_field",
    b"decrypt_field",
];

static METRICS: [AtomicU64; FIELDS] = [const { AtomicU64::new(0) }; FIELDS];

type OpLog = unsafe extern "C" fn(*const c_char, i32, usize, u64, *mut c_void);
/// Callback and user data are replaced together; the callback runs unlocked
/// so that it may reinstall itself.
static OP_LOG: Mutex<(Option<OpLog>, usize)> = Mutex::new((None, 0));

/// Mirrors the historical `zuptsdk_metrics_t`: fourteen `uint64_t` fields.
#[repr(C)]
pub struct Metrics([u64; FIELDS]);

fn snapshot() -> [u64; FIELDS] {
    std::array::from_fn(|i| METRICS[i].load(Relaxed))
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_metrics_snapshot(out: *mut Metrics) {
    if let Some(out) = out.as_mut() {
        out.0 = snapshot();
    }
}

#[no_mangle]
pub extern "C" fn zuptsdk_metrics_reset() {
    for counter in &METRICS {
        counter.store(0, Relaxed);
    }
}

fn render(values: &[u64; FIELDS]) -> String {
    let [ep, dp, ew, dw, ef, df, fe, fd, fm, fc, ff, be, bd, lat] = *values;
    format!(
        "# HELP zuptsdk_encrypt_total Total encryption operations\n\
         # TYPE zuptsdk_encrypt_total counter\n\
         zuptsdk_encrypt_total{{op=\"pq\"}} {ep}\n\
         zuptsdk_encrypt_total{{op=\"password\"}} {ew}\n\
         zuptsdk_encrypt_total{{op=\"field\"}} {ef}\n\
         # HELP zuptsdk_decrypt_total Total decryption operations\n\
         # TYPE zuptsdk_decrypt_total counter\n\
         zuptsdk_decrypt_total{{op=\"pq\"}} {dp}\n\
         zuptsdk_decrypt_total{{op=\"password\"}} {dw}\n\
         zuptsdk_decrypt_total{{op=\"field\"}} {df}\n\
         # HELP zuptsdk_failures_total Total failures by type\n\
         # TYPE zuptsdk_failures_total counter\n\
         zuptsdk_failures_total{{type=\"encrypt\"}} {fe}\n\
         zuptsdk_failures_total{{type=\"decrypt\"}} {fd}\n\
         zuptsdk_failures_total{{type=\"mac\"}} {fm}\n\
         zuptsdk_failures_total{{type=\"commitment\"}} {fc}\n\
         zuptsdk_failures_total{{type=\"fault\"}} {ff}\n\
         # HELP zuptsdk_bytes_total Total bytes processed\n\
         # TYPE zuptsdk_bytes_total counter\n\
         zuptsdk_bytes_total{{direction=\"encrypted\"}} {be}\n\
         zuptsdk_bytes_total{{direction=\"decrypted\"}} {bd}\n\
         # HELP zuptsdk_latency_ns_total Total accumulated op latency\n\
         # TYPE zuptsdk_latency_ns_total counter\n\
         zuptsdk_latency_ns_total {lat}\n"
    )
}

/// Returns the text length, or -1 when `buf` is null or `buf_sz` cannot hold
/// the text and its NUL. Like the historical snprintf, a short nonempty
/// buffer still receives the truncated, NUL-terminated prefix. The header's
/// promise that a null buffer returns the required size was never true.
#[no_mangle]
pub unsafe extern "C" fn zuptsdk_metrics_render_prometheus(buf: *mut c_char, buf_sz: usize) -> i32 {
    let text = render(&snapshot());
    if buf.is_null() {
        return -1;
    }
    let copied = text.len().min(buf_sz.saturating_sub(1));
    if buf_sz > 0 {
        ptr::copy_nonoverlapping(text.as_ptr(), buf.cast::<u8>(), copied);
        buf.add(copied).write(0);
    }
    if text.len() < buf_sz {
        // The text is a few hundred bytes plus 14 decimal u64 values.
        text.len() as i32
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "C" fn zuptsdk_set_op_log(cb: Option<OpLog>, userdata: *mut c_void) {
    let mut log = OP_LOG.lock().unwrap_or_else(|e| e.into_inner());
    *log = (cb, userdata as usize);
}

/// Counter semantics decoded from the 2.0.3 machine code. A null `op`, which
/// crashed the historical runtime, is ignored.
#[no_mangle]
pub unsafe extern "C" fn zuptsdk__metrics_record(
    op: *const c_char,
    rc: i32,
    bytes: usize,
    duration_ns: u64,
) {
    if op.is_null() {
        return;
    }
    let name = CStr::from_ptr(op).to_bytes();
    if let Some(index) = OPERATIONS.iter().position(|known| *known == name) {
        METRICS[index].fetch_add(1, Relaxed);
    }
    let encrypt = name.starts_with(b"encrypt");
    if rc == 0 {
        let total = if encrypt {
            BYTES_ENCRYPTED
        } else {
            BYTES_DECRYPTED
        };
        METRICS[total].fetch_add(bytes as u64, Relaxed);
    } else {
        let failures = if encrypt {
            ENCRYPT_FAILURES
        } else {
            DECRYPT_FAILURES
        };
        METRICS[failures].fetch_add(1, Relaxed);
        let kind = match rc {
            -7 => Some(MAC_FAILURES),
            -8 => Some(COMMITMENT_FAILURES),
            -20 => Some(FAULT_DETECTIONS),
            _ => None,
        };
        if let Some(kind) = kind {
            METRICS[kind].fetch_add(1, Relaxed);
        }
    }
    METRICS[TOTAL_LATENCY].fetch_add(duration_ns, Relaxed);
    let (cb, userdata) = *OP_LOG.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(cb) = cb {
        cb(op, rc, bytes, duration_ns, userdata as *mut c_void);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Counters are process-wide; one test owns them.
    #[test]
    fn record_snapshot_render_reset_and_log() {
        unsafe extern "C" fn log(op: *const c_char, rc: i32, n: usize, ns: u64, ud: *mut c_void) {
            let seen = &mut *ud.cast::<Vec<(Vec<u8>, i32, usize, u64)>>();
            seen.push((CStr::from_ptr(op).to_bytes().to_vec(), rc, n, ns));
        }
        let mut seen: Vec<(Vec<u8>, i32, usize, u64)> = Vec::new();
        zuptsdk_metrics_reset();
        unsafe {
            zuptsdk_set_op_log(Some(log), (&mut seen as *mut Vec<_>).cast());
            zuptsdk__metrics_record(c"encrypt_pq".as_ptr(), 0, 100, 5);
            zuptsdk__metrics_record(c"decrypt_field".as_ptr(), -7, 9, 1);
            zuptsdk__metrics_record(c"encrypt_password".as_ptr(), -8, 9, 1);
            zuptsdk__metrics_record(c"other".as_ptr(), -20, 3, 1);
            zuptsdk__metrics_record(c"encrypt".as_ptr(), 0, 7, 1);
            zuptsdk__metrics_record(ptr::null(), 0, 1, 1);
            zuptsdk_set_op_log(None, ptr::null_mut());
            zuptsdk__metrics_record(c"decrypt_pq".as_ptr(), 0, 11, 2);
        }
        assert_eq!(seen.len(), 5);
        assert_eq!(seen[1], (b"decrypt_field".to_vec(), -7, 9, 1));
        let mut out = Metrics([u64::MAX; FIELDS]);
        unsafe { zuptsdk_metrics_snapshot(&mut out) };
        assert_eq!(out.0, [1, 1, 1, 0, 0, 1, 1, 2, 1, 1, 1, 107, 11, 11]);
        unsafe { zuptsdk_metrics_snapshot(ptr::null_mut()) };

        let expected = render(&out.0);
        let mut buf = vec![0x7f as c_char; expected.len() + 1];
        let n = unsafe { zuptsdk_metrics_render_prometheus(buf.as_mut_ptr(), buf.len()) };
        assert_eq!(n as usize, expected.len());
        assert_eq!(
            unsafe { CStr::from_ptr(buf.as_ptr()) }.to_bytes(),
            expected.as_bytes()
        );
        let mut short = [0x7f as c_char; 8];
        assert_eq!(
            unsafe { zuptsdk_metrics_render_prometheus(short.as_mut_ptr(), 8) },
            -1
        );
        assert_eq!(
            unsafe { CStr::from_ptr(short.as_ptr()) }.to_bytes(),
            b"# HELP "
        );
        assert_eq!(
            unsafe { zuptsdk_metrics_render_prometheus(ptr::null_mut(), 0) },
            -1
        );

        zuptsdk_metrics_reset();
        unsafe { zuptsdk_metrics_snapshot(&mut out) };
        assert_eq!(out.0, [0; FIELDS]);
    }
}
