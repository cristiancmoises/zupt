// SPDX-License-Identifier: AGPL-3.0-or-later
fn main() {
    #[cfg(feature = "desktop")]
    {
        let mut compiler = cpp_build::Config::new();
        let headers =
            std::path::PathBuf::from(std::env::var_os("DEP_QT_INCLUDE_PATH").expect("Qt headers"));
        compiler.include(&headers).include("src");
        println!("cargo:rerun-if-env-changed=ZUPT_QT_PDF_INCLUDE");
        println!("cargo:rerun-if-env-changed=ZUPT_QT_PDF_LIBRARY");
        let pdf = std::env::var_os("ZUPT_QT_PDF_INCLUDE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| headers.clone());
        let pdf_framework = std::path::PathBuf::from(
            std::env::var_os("DEP_QT_LIBRARY_PATH").expect("Qt libraries"),
        )
        .join("QtPdf.framework")
        .is_dir();
        if pdf_framework || pdf.join("QtPdf/QPdfDocument").is_file() {
            compiler.include(pdf).define("ZUPT_PDF", None);
            if let Some(library) = std::env::var_os("ZUPT_QT_PDF_LIBRARY") {
                println!(
                    "cargo:rustc-link-search=native={}",
                    std::path::PathBuf::from(library).display()
                );
            }
            if pdf_framework {
                println!("cargo:rustc-link-lib=framework=QtPdf");
            } else {
                let debug = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
                    && std::env::var("DEBUG").as_deref() == Ok("true");
                println!(
                    "cargo:rustc-link-lib=Qt6Pdf{}",
                    if debug { "d" } else { "" }
                );
            }
        } else {
            println!("cargo:warning=Qt PDF headers unavailable, building without PDF preview");
        }
        println!("cargo:rerun-if-changed=src/vault_media.h");
        println!("cargo:rerun-if-env-changed=ZUPT_QT_MULTIMEDIA_INCLUDE");
        let multimedia = std::env::var_os("ZUPT_QT_MULTIMEDIA_INCLUDE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| headers.clone());
        let library = std::path::PathBuf::from(
            std::env::var_os("DEP_QT_LIBRARY_PATH").expect("Qt libraries"),
        );
        let framework = library.join("QtMultimedia.framework").is_dir();
        if framework || multimedia.join("QtMultimedia/QMediaPlayer").is_file() {
            compiler.include(multimedia).define("ZUPT_VIDEO", None);
            if framework {
                println!("cargo:rustc-link-lib=framework=QtMultimedia");
            } else {
                let debug = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
                    && std::env::var("DEBUG").as_deref() == Ok("true");
                let suffix = if debug { "d" } else { "" };
                println!("cargo:rustc-link-lib=Qt6Multimedia{suffix}");
            }
        } else {
            println!("cargo:warning=Qt Multimedia headers unavailable, building image-only vault");
        }
        for flag in std::env::var("DEP_QT_COMPILE_FLAGS")
            .expect("Qt compiler flags")
            .split_terminator(';')
        {
            compiler.flag(flag);
        }
        println!("cargo:rerun-if-changed=src/qt_platform.rs");
        compiler.build("src/qt_platform.rs");
    }
}
