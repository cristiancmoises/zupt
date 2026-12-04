# Zupt downstream changes

The vendored qmetaobject_impl 0.2.10 retains its original MIT license and
upstream copyright notices.

The QObject/QGadget signal-index generator uses `std::mem::offset_of!` instead
of forming a field reference through a null pointer. The original expression
has undefined behavior and aborts with a null-pointer check in a debug build.
Zupt's GUI requires Rust 1.93, which supports the replacement macro.

The GUI's `generated_signal_lookup_matches_live_field_offsets` test checks all
seven backend signals through the generated Qt meta-call against offsets from
a live object, using the linked Qt version's `IndexOfMethod` enum value.

The vendored qmetaobject manifest also names this local macro crate directly.
The explicit path applies when qmetaobject is a standalone Cargo root, without
relying on the GUI application's top-level Cargo patch table. The upstream
`Cargo.toml.orig` files remain unchanged as provenance.
