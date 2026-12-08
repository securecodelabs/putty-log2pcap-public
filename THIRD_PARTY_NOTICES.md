# Third-party notices

Original project code is licensed under Apache-2.0. Rust dependencies retain their
upstream terms. Exact dependency versions are recorded in `Cargo.lock`.

Declared licenses and supplied license/copyright notices for all locked crates,
including platform-specific dependencies, are collected in
[CRATE_LICENSES.txt](third_party/rust/CRATE_LICENSES.txt). Regenerate after changing
dependencies, using the same Rust toolchain as CI:

```powershell
cargo +1.90.0 fetch --locked
python scripts/dependency-licenses.py
python scripts/dependency-licenses.py --check
```

The generated bundle contains license texts only, not crate source or binaries.
The Rust standard library and toolchain runtime retain their upstream terms.
[The Rust 1.90.0 copyright bundle](third_party/rust/COPYRIGHT.html) is retained
for the CI-pinned toolchain and included in release archives. Refresh it when
changing that toolchain. Inclusion does not mean the compiler is bundled.

`tests/fixtures/prompt.log` and `terminal.log` contain synthetic host-test output,
not real captures or private network identifiers. No PuTTY code is included.
