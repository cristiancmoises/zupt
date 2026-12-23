// SPDX-License-Identifier: AGPL-3.0-or-later
use cpp::cpp;
use qmetaobject::{QString, QUrl, QmlEngine};

cpp! {{
    #include <QtCore/QUrl>
    #include <QtCore/QCoreApplication>
    #include <QtCore/QTimer>
    #include <QtCore/QEvent>
    #include <QtCore/QObject>
    #include <QtCore/QVariant>
    #include <QtGui/QGuiApplication>
    #include <QtGui/QIcon>
    #include <QtGui/QPixmap>
    #include <QtGui/QScreen>
    #include <QtGui/QWindow>
    #include <QtQml/QQmlApplicationEngine>
    #include <QtQml/QQmlContext>
    #include <QtCore/QString>
    #include "vault_media.h"

    class ZuptExposeLatch final : public QObject {
    public:
        explicit ZuptExposeLatch(QWindow *window) : QObject(window), window_(window) {}
    protected:
        bool eventFilter(QObject *watched, QEvent *event) override {
            if (watched == window_ && event->type() == QEvent::Expose && window_->isExposed()) {
                window_->setProperty("zupt_exposed_once", true);
            }
            return QObject::eventFilter(watched, event);
        }
    private:
        QWindow *window_;
    };
}}

#[cfg(test)]
pub(crate) fn index_of_method_call() -> u32 {
    // Use the enum from the linked Qt headers; Qt 5 and Qt 6 number it differently.
    unsafe {
        cpp!([] -> u32 as "unsigned int" {
            return static_cast<unsigned int>(QMetaObject::IndexOfMethod);
        })
    }
}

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

pub fn set_application_icon() -> bool {
    // Called after QApplication exists and the icon resources are registered.
    unsafe {
        cpp!([] -> bool as "bool" {
            const QPixmap pixmap(QStringLiteral(":/zupt/icons/zupt-icon.png"));
            if (pixmap.isNull()) return false;
            QGuiApplication::setWindowIcon(QIcon(pixmap));
            return true;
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

/// Return Qt's selected backend without guessing from the desktop environment.
pub fn platform_name() -> QString {
    unsafe {
        cpp!([] -> QString as "QString" {
            return QGuiApplication::platformName();
        })
    }
}

/// Apply placement and activation only where X11 permits client-side control.
pub fn place_xcb_window(engine: &QmlEngine) {
    let ptr = engine.cpp_ptr();
    unsafe {
        cpp!([ptr as "QQmlApplicationEngine *"] {
            if (QGuiApplication::platformName() != QStringLiteral("xcb")) return;
            const auto roots = ptr->rootObjects();
            if (roots.isEmpty()) return;
            auto *window = qobject_cast<QWindow *>(roots.first());
            if (!window) return;
            auto *screen = QGuiApplication::primaryScreen();
            if (screen) {
                auto frame = window->frameGeometry();
                frame.moveCenter(screen->availableGeometry().center());
                window->setPosition(frame.topLeft());
            }
            window->raise();
            window->requestActivate();
        });
    }
}

/// Install a window-owned event filter so a later hidden/minimized state does
/// not erase evidence that the compositor exposed the first frame.
pub fn install_expose_latch(engine: &QmlEngine) -> bool {
    let ptr = engine.cpp_ptr();
    unsafe {
        cpp!([ptr as "QQmlApplicationEngine *"] -> bool as "bool" {
            const auto roots = ptr->rootObjects();
            if (roots.isEmpty()) return false;
            auto *window = qobject_cast<QWindow *>(roots.first());
            if (!window) return false;
            window->setProperty("zupt_exposed_once", window->isExposed());
            auto *latch = new ZuptExposeLatch(window);
            window->installEventFilter(latch);
            return true;
        })
    }
}

pub fn window_exposed_once(engine: &QmlEngine) -> bool {
    let ptr = engine.cpp_ptr();
    unsafe {
        cpp!([ptr as "QQmlApplicationEngine *"] -> bool as "bool" {
            const auto roots = ptr->rootObjects();
            if (roots.isEmpty()) return false;
            auto *window = qobject_cast<QWindow *>(roots.first());
            return window && (window->property("zupt_exposed_once").toBool() || window->isExposed());
        })
    }
}

pub fn backend_busy(engine: &QmlEngine) -> bool {
    let ptr = engine.cpp_ptr();
    unsafe {
        cpp!([ptr as "QQmlApplicationEngine *"] -> bool as "bool" {
            const auto backend = ptr->rootContext()->contextProperty("zuptBackend").value<QObject *>();
            if (!backend) return true;
            const auto busy = backend->property("busy");
            return !busy.isValid() || busy.toBool();
        })
    }
}

pub fn fallback_allowed(
    platform: &str,
    exposed_once: bool,
    display_available: bool,
    opted_out: bool,
    already_retried: bool,
    busy: bool,
) -> bool {
    platform.starts_with("wayland")
        && !exposed_once
        && display_available
        && !opted_out
        && !already_retried
        && !busy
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

// The engine owns the provider. These calls run on the GUI thread with a
// live engine. Media bytes are copied before the Rust slice is released.
pub fn install_vault(engine: &QmlEngine) {
    let ptr = engine.cpp_ptr();
    unsafe {
        cpp!([ptr as "QQmlApplicationEngine *"] {
            ptr->addImageProvider(QStringLiteral("vault"), new VaultMedia);
        })
    }
}

pub fn vault_clear(engine: &QmlEngine, all: bool) {
    let ptr = engine.cpp_ptr();
    unsafe {
        cpp!([ptr as "QQmlApplicationEngine *", all as "bool"] {
            vaultMedia(ptr)->clear(all);
        })
    }
}

pub fn vault_load(engine: &QmlEngine, index: i32, thumb: bool, kind: &str, data: &[u8]) -> bool {
    let ptr = engine.cpp_ptr();
    let format = QString::from(kind);
    let bytes = data.as_ptr();
    let Ok(length) = i32::try_from(data.len()) else {
        return false;
    };
    unsafe {
        cpp!([ptr as "QQmlApplicationEngine *", index as "int", thumb as "bool",
              format as "QString", bytes as "const char *", length as "int"] -> bool as "bool" {
            return vaultMedia(ptr)->load(index, thumb, format.toLatin1(), bytes, length);
        })
    }
}

pub fn vault_frame(engine: &QmlEngine) -> i32 {
    let ptr = engine.cpp_ptr();
    unsafe {
        cpp!([ptr as "QQmlApplicationEngine *"] -> i32 as "int" {
            return vaultMedia(ptr)->frame();
        })
    }
}

pub fn vault_text(engine: &QmlEngine) -> QString {
    let ptr = engine.cpp_ptr();
    // The provider and the returned QString own their storage on the GUI thread.
    unsafe {
        cpp!([ptr as "QQmlApplicationEngine *"] -> QString as "QString" {
            return vaultMedia(ptr)->plainText();
        })
    }
}

pub fn vault_pages(engine: &QmlEngine) -> i32 {
    let ptr = engine.cpp_ptr();
    unsafe {
        cpp!([ptr as "QQmlApplicationEngine *"] -> i32 as "int" {
            return vaultMedia(ptr)->pageCount();
        })
    }
}

pub fn vault_page(engine: &QmlEngine, page: i32) -> bool {
    let ptr = engine.cpp_ptr();
    unsafe {
        cpp!([ptr as "QQmlApplicationEngine *", page as "int"] -> bool as "bool" {
            return vaultMedia(ptr)->page(page);
        })
    }
}

pub fn vault_video(engine: &QmlEngine, player: qmetaobject::QVariant) -> bool {
    let ptr = engine.cpp_ptr();
    unsafe {
        cpp!([ptr as "QQmlApplicationEngine *", player as "QVariant"] -> bool as "bool" {
            return vaultMedia(ptr)->attach(player);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::fallback_allowed;

    #[test]
    fn fallback_requires_unexposed_idle_wayland_and_available_x11() {
        assert!(fallback_allowed(
            "wayland", false, true, false, false, false
        ));
        assert!(fallback_allowed(
            "wayland-egl",
            false,
            true,
            false,
            false,
            false
        ));
        assert!(!fallback_allowed("xcb", false, true, false, false, false));
        assert!(!fallback_allowed(
            "wayland", true, true, false, false, false
        ));
        assert!(!fallback_allowed(
            "wayland", false, false, false, false, false
        ));
        assert!(!fallback_allowed(
            "wayland", false, true, true, false, false
        ));
        assert!(!fallback_allowed(
            "wayland", false, true, false, true, false
        ));
        assert!(!fallback_allowed(
            "wayland", false, true, false, false, true
        ));
    }
}
