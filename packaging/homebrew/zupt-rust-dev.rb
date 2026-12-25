# SPDX-License-Identifier: AGPL-3.0-or-later
class ZuptRustDev < Formula
  desc "Development snapshot of the Rust ZUPT CLI and C ABI SDK"
  homepage "https://github.com/cristiancmoises/zupt"
  url "https://codeload.github.com/cristiancmoises/zupt/tar.gz/b126974e9cd22b267d26eb4ec4aa98b77a038667"
  version "5.2.12-rust.b126974e"
  sha256 "9c939f75959c34f6ce0696057f088032bc9f4d61cdd4cb6ea46b288d4f6c1406"
  license all_of: [
    "AGPL-3.0-or-later", "GPL-3.0-or-later", "Apache-2.0", "BSD-2-Clause",
    "BSD-3-Clause", "CC0-1.0", "MIT", "Unicode-3.0"
  ]

  depends_on "make" => :build
  depends_on "rust" => :build
  # On Linux, Homebrew's Landlock sandbox denies the cross-directory links and
  # renames that ZUPT 5.2.12 uses to publish its output, so its tests fail there.
  depends_on :macos
  conflicts_with "zupt", because: "both install the zupt executable"

  def install
    # Homebrew adds target-cpu=native to source builds. The vendored
    # curve25519-dalek does not compile that way on AVX-512 IFMA processors.
    ENV["HOMEBREW_RUSTFLAGS"] = ""
    flags = %W[IMPLEMENTATION=rust WITH_SDK=0 WITH_PQBOX=0 WITH_JASMIN=0 INSTALL_LEGACY_ALIAS=0 PREFIX=#{prefix}]
    system "gmake", *flags, "all", "sdk"
    system "gmake", *flags, "test-rust-sdk", "sdk-verify-symbols"
    system "gmake", *flags, "install", "sdk-install"
  end

  test do
    assert_match(/^Implementation: Rust$/, shell_output("#{bin}/zupt version"))
    assert_path_exists include/"zuptsdk.h"
    assert_path_exists lib/"pkgconfig/zuptsdk.pc"
    (testpath/"input.bin").binwrite("ZUPT\x00\xFF".b)
    system bin/"zupt", "compress", "sample.zupt", "input.bin"
    system bin/"zupt", "test", "sample.zupt"
    system bin/"zupt", "extract", "-o", "restored", "sample.zupt"
    assert_equal (testpath/"input.bin").binread, (testpath/"restored/input.bin").binread
  end
end
