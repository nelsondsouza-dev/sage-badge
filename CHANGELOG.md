# Changelog

All notable changes to `sage-badge` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-20

### Added
- Tag-only release workflow building prebuilt binaries for `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, and `aarch64-apple-darwin` with `SHA256SUMS.txt`.
- Homebrew tap install instructions (`nelsondsouza-dev/tap`), `cargo-binstall` metadata, and crates.io publish metadata.
- Local `./scripts/release.sh` helper enforcing clean tree, matching version, changelog entry, and passing CI before tagging.

### Changed
- Enable bundled SQLite (`rusqlite` `bundled` feature) so release binaries have no runtime `libsqlite3` dependency.
- Gate Linux-only `landlock` dependency under `cfg(target_os = "linux")` with fail-closed non-Linux stubs so `sage-badge` builds cleanly on macOS.
- Align `Cargo.toml` version to `0.2.1` (previously lagged behind tag `v0.2.0`).
- Bump `tracing-subscriber` from `0.3.23` to `0.3.24`.

## [0.2.0] - 2026-12-19

### Added
- Global `--harness` override.
- Rewritten `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, and Diataxis documentation tree.

### Changed
- Scrubbed internal comments and updated local CI checks and dependencies.

## [0.1.0] - 2026-12-18

### Added
- Initial public release of `sage-badge` (`badge` CLI and `sage_badge` library).

[0.2.1]: https://github.com/nelsondsouza-dev/sage-badge/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/nelsondsouza-dev/sage-badge/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/nelsondsouza-dev/sage-badge/releases/tag/v0.1.0
