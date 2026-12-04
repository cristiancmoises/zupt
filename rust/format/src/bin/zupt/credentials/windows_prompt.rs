// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{invalid, io, Zeroizing};

fn read_keys(mut next: impl FnMut() -> io::Result<u8>) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut password = Zeroizing::new(Vec::with_capacity(255));
    let mut overflow = false;
    loop {
        match next()? {
            b'\r' | b'\n' => break,
            0 | 0xe0 => {
                next()?;
            } // The CRT returns an additional scan code.
            3 => {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "password prompt interrupted",
                ))
            }
            8 => {
                password.pop();
            }
            _ if password.len() == 255 => overflow = true,
            byte => password.push(byte),
        }
    }
    if overflow {
        return Err(invalid("password exceeds 255 bytes"));
    }
    if password.is_empty() {
        return Err(invalid("password cannot be empty"));
    }
    Ok(password)
}

#[cfg(windows)]
pub(super) fn prompt(confirm: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    use ctutils::CtEq;
    use std::io::Write;
    let mut input = zupt_linux_io::console::Console::standard_input()?;
    let mut output = io::stderr().lock();
    let mut ask = |message: &[u8]| {
        output.write_all(message)?;
        output.flush()?;
        let result = read_keys(|| input.read_hidden());
        output.write_all(b"\n")?;
        output.flush()?;
        result
    };
    let password = ask(b"Password: ")?;
    if confirm {
        let second = ask(b"Confirm:  ")?;
        if !bool::from(password.as_slice().ct_eq(second.as_slice())) {
            return Err(invalid("Passwords do not match."));
        }
    }
    Ok(password)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_key_input_edits_skips_scan_codes_and_drains_long_lines() {
        let mut keys = [b'a', 0xe0, 72, b'b', 8, b'c', b'\r'].into_iter();
        assert_eq!(
            read_keys(|| Ok(keys.next().unwrap())).unwrap().as_slice(),
            b"ac"
        );
        let mut keys = std::iter::repeat_n(b'x', 256).chain([8, b'\r', b'z']);
        assert!(read_keys(|| Ok(keys.next().unwrap())).is_err());
        assert_eq!(keys.next(), Some(b'z'));
        assert_eq!(
            read_keys(|| Ok(3)).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }
}
