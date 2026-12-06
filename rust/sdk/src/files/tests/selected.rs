// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use crate::api::{zuptsdk_ctx_create, zuptsdk_ctx_destroy, zuptsdk_ctx_set_progress_callback};
use std::{ffi::c_void, os::unix::fs::symlink};

struct Progress {
    replacement: PathBuf,
    alias: PathBuf,
    retargeted: bool,
    cancel: bool,
}

unsafe extern "C" fn redirect(user: *mut c_void, done: u64, total: u64) -> i32 {
    let state = &mut *user.cast::<Progress>();
    if done != 0 && total == 0 && !state.retargeted {
        if fs::rename(&state.replacement, &state.alias).is_err() {
            return 1;
        }
        state.retargeted = true;
    }
    i32::from(state.cancel && total != 0 && done == total)
}

#[test]
fn exported_extraction_pins_selected_alias_and_honors_late_cancellation() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let data = b"staged bytes";
    let mut archive = Cursor::new(Vec::new());
    zupt_format::writer::write_single_reader(
        &mut archive,
        "nested/member",
        data.len() as u64,
        &mut data.as_slice(),
        WriteOptions {
            compression: Compression::Store,
            layout: Layout::Flat,
            block_size: 16,
            index_level: 7,
            comment: Default::default(),
        },
        1,
        DiskEncryption::Plain,
    )?;
    let archive = archive.into_inner();
    struct Context(*mut Ctx);
    impl Drop for Context {
        fn drop(&mut self) {
            unsafe { zuptsdk_ctx_destroy(self.0) };
        }
    }
    let mut ctx = Context(ptr::null_mut());
    assert_eq!(unsafe { zuptsdk_ctx_create(&mut ctx.0) }, 0);
    let selected = scratch.0.join("selected");
    let other = scratch.0.join("other");
    let alias = scratch.path("alias");
    fs::create_dir(&selected)?;
    fs::create_dir(&other)?;
    let mut state = Progress {
        alias: scratch.0.join("alias"),
        replacement: scratch.0.join("replacement"),
        retargeted: false,
        cancel: true,
    };
    symlink(&selected, &state.alias)?;
    let extract = |state: &mut Progress| unsafe {
        assert_eq!(
            zuptsdk_ctx_set_progress_callback(ctx.0, Some(redirect), ptr::from_mut(state).cast()),
            0
        );
        zuptsdk_extract_to_dir(
            ctx.0,
            archive.as_ptr(),
            archive.len(),
            alias.as_ptr(),
            ptr::null_mut(),
            ptr::null(),
        )
    };

    symlink(&other, &state.replacement)?;
    if cfg!(feature = "libvuptsdk-base") {
        assert_eq!(extract(&mut state), 0);
        assert!(!state.retargeted);
        fs::rename(&state.replacement, &state.alias)?;
    } else {
        assert_eq!(extract(&mut state), -19);
        assert!(state.retargeted);
        assert!(!selected.join("nested").exists());
        assert!(!other.join("nested").exists());
        symlink(&selected, &state.replacement)?;
        fs::rename(&state.replacement, &state.alias)?;
        symlink(&other, &state.replacement)?;
        state.cancel = false;
        state.retargeted = false;
        assert_eq!(extract(&mut state), 0);
        assert!(state.retargeted);
    }
    assert_eq!(fs::read(selected.join("nested/member"))?, data);
    assert!(!other.join("nested").exists());

    // A link below the selected root is an archive-member component.
    let outside = scratch.0.join("outside");
    fs::create_dir(&outside)?;
    symlink(&outside, other.join("nested"))?;
    assert_ne!(extract(&mut state), 0);
    assert!(!outside.join("member").exists());
    Ok(())
}
