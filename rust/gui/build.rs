// SPDX-License-Identifier: AGPL-3.0-or-later
fn main() {
    #[cfg(feature = "desktop")]
    {
        let mut compiler = cpp_build::Config::new();
        compiler.include(std::env::var_os("DEP_QT_INCLUDE_PATH").expect("Qt headers"));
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
