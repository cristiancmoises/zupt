// SPDX-License-Identifier: AGPL-3.0-or-later
//! Native document regression against synthetic recipient-encrypted fixtures.
#![recursion_limit = "512"]

#[path = "../src/qt_adapter.rs"]
#[expect(
    clippy::useless_transmute,
    reason = "qmetaobject_impl signal arguments"
)]
pub mod qt_adapter;
#[path = "../src/qt_platform.rs"]
pub mod qt_platform;
#[path = "../src/ui.rs"]
mod ui;

use qmetaobject::{
    qt_base_class, qt_method, single_shot, QObject, QObjectBox, QString, QUrl, QmlEngine,
};
use std::{cell::Cell, path::PathBuf, rc::Rc, time::Duration};
use zupt_gui::launch::Selection;

#[derive(Default, QObject)]
struct ResultProbe {
    base: qt_base_class!(trait QObject),
    finish: qt_method!(fn(&mut self, passed: bool)),
    passed: bool,
}

impl ResultProbe {
    fn finish(&mut self, passed: bool) {
        self.passed = passed;
    }
}

fn main() {
    let fixture =
        PathBuf::from(std::env::var_os("ZUPT_DOCUMENT_FIXTURE").expect("fixture directory"));
    let output =
        PathBuf::from(std::env::var_os("ZUPT_DOCUMENT_OUTPUT").expect("new output directory"));
    assert!(fixture.is_absolute() && output.is_absolute() && !output.exists());
    std::fs::create_dir(&output).unwrap();
    let isolated = output.join("isolated");
    std::fs::create_dir(&isolated).unwrap();
    for name in ["sample.zupt", "private.key", "wrong.key"] {
        std::fs::copy(fixture.join(name), isolated.join(name)).unwrap();
    }
    // Files the managed edits may legitimately create live apart from the
    // isolated viewer directory, which must stay untouched.
    let outputs = output.join("outputs");
    std::fs::create_dir(&outputs).unwrap();
    std::fs::create_dir(outputs.join("copied")).unwrap();
    std::fs::write(outputs.join("extra.txt"), b"extra").unwrap();
    std::env::set_current_dir(&isolated).unwrap();
    let probe = QObjectBox::new(ResultProbe::default());
    let backend = QObjectBox::new(qt_adapter::Backend::new(
        Selection::Keys,
        false,
        Rc::new(Cell::new(false)),
    ));
    ui::register();
    let mut engine = QmlEngine::new();
    qt_platform::install_vault(&engine);
    engine.set_object_property("zuptBackend".into(), backend.pinned());
    engine.set_object_property("probe".into(), probe.pinned());
    engine.set_property(
        "documentDirectory".into(),
        QString::from(isolated.to_str().unwrap()).into(),
    );
    engine.set_property(
        "outputDirectory".into(),
        QString::from(outputs.to_str().unwrap()).into(),
    );
    engine.load_data_as(
        include_str!("../tests/VaultDocuments.qml").into(),
        QUrl::from(QString::from("qrc:/zupt/VaultDocuments.qml")),
    );
    assert!(qt_platform::loaded(&engine));
    let engine = Rc::new(engine);
    backend.pinned().borrow_mut().engine = Rc::downgrade(&engine);
    let deadline = Rc::downgrade(&engine);
    single_shot(Duration::from_secs(90), move || {
        if let Some(engine) = deadline.upgrade() {
            eprintln!("FAIL document workflow timed out");
            engine.quit();
        }
    });
    engine.exec();
    assert!(probe.pinned().borrow().passed, "document workflow failed");
    assert_eq!(backend.pinned().borrow().vaultCount, 0);
    for name in ["sample.zupt", "private.key", "wrong.key"] {
        assert!(
            std::fs::read(fixture.join(name)).unwrap()
                == std::fs::read(isolated.join(name)).unwrap(),
            "fixture changed"
        );
    }
    assert_eq!(
        std::fs::read_dir(&isolated).unwrap().count(),
        3,
        "unexpected extracted files"
    );
    let listing = |dir: &PathBuf| {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    assert_eq!(listing(&output), ["isolated", "outputs"], "unexpected output files");
    // The edited archive, the copied member and the added source: no partial
    // archive and no temporary plaintext folder survive.
    assert_eq!(
        listing(&outputs),
        ["copied", "edited.zupt", "extra.txt"],
        "unexpected managed files"
    );
    assert_eq!(listing(&outputs.join("copied")), ["notes.txt"]);
    assert_eq!(
        std::fs::read(outputs.join("copied/notes.txt")).unwrap(),
        "<b>a\u{e7}\u{e3}o</b>\nSynthetic document\n".as_bytes()
    );
    println!("native document workflow: passed; no extracted files");
}
