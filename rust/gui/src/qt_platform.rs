// SPDX-License-Identifier: AGPL-3.0-or-later
use cpp::cpp;
use qmetaobject::{QString, QUrl, QmlEngine};

cpp! {{
    #include <QtCore/QUrl>
    #include <QtCore/QCoreApplication>
    #include <QtCore/QTimer>
    #include <QtQml/QQmlApplicationEngine>
    #include <QtCore/QString>
}}

/// Qt performs platform-specific conversion for drive letters, UNC, file URL
/// escaping and Unicode. Ignore remote drops and non-file schemes.
pub fn local_path(url: QUrl) -> QString {
    // The cpp crate checks the layout of both Qt types at build time. The
    // borrowed, initialized QUrl lives through the call. Qt returns an owned QString.
    unsafe {
        cpp!([url as "QUrl"] -> QString as "QString" {
            return url.isLocalFile() ? url.toLocalFile() : QString();
        })
    }
}

pub fn loaded(engine: &QmlEngine) -> bool {
    let ptr = engine.cpp_ptr();
    // QmlEngine owns a live QQmlApplicationEngine; the pointer never escapes.
    unsafe {
        cpp!([ptr as "QQmlApplicationEngine *"] -> bool as "bool" {
            return !ptr->rootObjects().isEmpty();
        })
    }
}

/// An exposed frame can arrive while load_url is still constructing the window.
/// Queue termination so it is delivered inside QApplication::exec.
pub fn quit_after_frame() {
    unsafe {
        cpp!([] {
            QTimer::singleShot(0, QCoreApplication::instance(), [] { QCoreApplication::quit(); });
        });
    }
}
