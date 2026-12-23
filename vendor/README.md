# Vendored from anthropics/crypto-notes

`table-vrf` is `notes/000013-pq-vrf/designs/d-hash/rust`, and `vrf-primitives` is `notes/000013-pq-vrf/code/primitives`, from https://github.com/anthropics/crypto-notes (initial release, 2026-12-22). Both are dual-licensed MIT or CC0 (copies here). `dropped.rs` is `notes/000013-pq-vrf/code/dropped.rs`.

Only two paths were changed so that the crates build from here: the `vrf-primitives` dependency path, and the `#[path]` of `dropped.rs` in `table-vrf/src/lib.rs`. Nothing else is edited. We use the crate as the reference prover and as the source of test vectors; the on-chain verifier is our own re-implementation and is tested against it.

Windows patch: three tests (`a_drop_erases` and two like it in `chains.rs` and `lottery/owner.rs`) read `/proc/self/mem` to check that dropped secrets are wiped. They are marked `ignore` when not on Unix, and `dropped.rs` compiles on Windows without running. They still run on Linux.
