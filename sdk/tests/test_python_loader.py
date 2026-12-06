# SPDX-License-Identifier: AGPL-3.0-or-later
"""Library discovery tests without loading a native library."""

import importlib.util
import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

BINDING = Path(__file__).resolve().parents[1] / "bindings/python/zuptsdk.py"


class LibraryDiscoveryTests(unittest.TestCase):
    def load(self, platform, accepted, override=None, legacy=None):
        calls = []
        library = SimpleNamespace(
            zuptsdk_version_string=lambda: b"1.0.0",
            zuptsdk_implementation=lambda: b"Rust",
        )

        class FakeFFI:
            def cdef(self, declaration):
                pass

            def dlopen(self, name):
                calls.append(name)
                if legacy and name in legacy:
                    return legacy[name]
                if accepted(name):
                    return library
                raise OSError("fixture library unavailable")

            NULL = None

            def dlclose(self, library):
                pass

            def string(self, value):
                return value

        spec = importlib.util.spec_from_file_location("fixture_zuptsdk", BINDING)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        with (
            mock.patch.dict(sys.modules, {"cffi": SimpleNamespace(FFI=FakeFFI)}),
            mock.patch.object(sys, "platform", platform),
            mock.patch.dict(os.environ, {}, clear=True),
        ):
            if override is not None:
                os.environ["ZUPTSDK_LIBRARY"] = override
            try:
                spec.loader.exec_module(module)
            except OSError as error:
                return calls, error
        return calls, module

    def test_linux_retains_versioned_soname_discovery(self):
        calls, result = self.load("linux", lambda name: name == "libzuptsdk.so.1")
        self.assertNotIsInstance(result, OSError)
        self.assertEqual(calls, ["libzuptsdk.so.1"])

    def test_legacy_system_library_with_same_version_does_not_shadow_rust(self):
        expected = BINDING.parents[2] / "build/libzuptsdk.so.1"
        legacy = SimpleNamespace(zuptsdk_version_string=lambda: b"1.0.0")
        calls, result = self.load(
            "linux",
            lambda name: Path(name) == expected,
            legacy={"libzuptsdk.so.1": legacy, "libzuptsdk.so": legacy},
        )
        if isinstance(result, OSError):
            self.fail(str(result))
        self.assertEqual(Path(calls[-1]), expected)
        self.assertEqual(result.__version__, "1.0.0")

    def test_explicit_library_without_rust_identity_fails_closed(self):
        selected = str(BINDING.parent / "selected")
        libraries = (
            SimpleNamespace(zuptsdk_version_string=lambda: b"1.0.0"),
            SimpleNamespace(zuptsdk_implementation=lambda: b"C"),
            SimpleNamespace(zuptsdk_implementation=lambda: None),
        )
        for library in libraries:
            calls, result = self.load(
                "linux", lambda name: True, selected, legacy={selected: library}
            )
            self.assertIsInstance(result, OSError)
            self.assertIn("Rust", str(result))
            self.assertEqual(calls, [selected])

    def test_macos_finds_the_make_development_dylib(self):
        # Match the SONAME path even when make has created its versioned symlink.
        expected = BINDING.parents[2] / "build/libzuptsdk.1.dylib"
        calls, result = self.load("darwin", lambda name: Path(name) == expected)
        self.assertNotIsInstance(result, OSError)
        self.assertEqual(Path(calls[-1]), expected)
        self.assertFalse(any(name.endswith(".so") or ".so." in name for name in calls))

    def test_windows_loads_an_adjacent_dll_without_searching_the_cwd(self):
        expected = BINDING.parent / "zuptsdk.dll"
        calls, result = self.load("win32", lambda name: Path(name) == expected)
        self.assertNotIsInstance(result, OSError)
        self.assertEqual(calls, [str(expected)])
        self.assertTrue(all(os.path.isabs(name) for name in calls))

    def test_windows_failure_never_tries_a_bare_dll_name(self):
        calls, result = self.load("win32", lambda name: False)
        self.assertIsInstance(result, OSError)
        self.assertTrue(calls)
        self.assertTrue(
            all(os.path.isabs(name) and name.endswith("zuptsdk.dll") for name in calls)
        )
        self.assertIn("ZUPTSDK_LIBRARY", str(result))

    def test_explicit_library_selection_is_first_and_authoritative(self):
        selected = str(BINDING.parent / "chosen-library")
        for platform in ("linux", "darwin", "win32"):
            with self.subTest(platform=platform):
                calls, result = self.load(
                    platform, lambda name: name != selected, selected
                )
                self.assertIsInstance(result, OSError)
                self.assertEqual(calls, [selected])
                calls, result = self.load(
                    platform, lambda name: name == selected, selected
                )
                self.assertNotIsInstance(result, OSError)
                self.assertEqual(calls, [selected])


if __name__ == "__main__":
    unittest.main()
