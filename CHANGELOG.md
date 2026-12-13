# Changelog for rhabdomancer

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Update copyright notice.
- Update dependencies.

## [1.2.1] - 2026-12-03

### Added

- Add the fortified `printf` family (e.g., `__printf_chk`, `__snprintf_chk`, `__syslog_chk`) to the list of insecure
  functions with low priority, since `_FORTIFY_SOURCE` doesn't prevent format string bugs.
- Add the `obstack_printf` family and their fortified variants to the list of insecure functions with low priority.
- Add `vsyslog` to the list of insecure functions.

### Changed

- Raise the minimum supported Rust version to 1.100.
- Host documentation on docs.rs instead of GitHub Pages.
- Update dependencies.
- Update documentation.
- Pin the call locations marked in `static_glibc` per platform, since IDA names glibc's aliases differently on Linux
  and macOS.
- Enable Cargo lints and fail CI on their warnings.
- Allow `unwrap`, `expect`, `panic!`, and indexing in tests via `clippy.toml`.

### Fixed

- Match glibc's `_IO_` aliases (e.g., `_IO_fwrite`), which IDA may pick over the plain name in statically linked
  binaries.

## [1.2.0] - 2026-11-06

### Added

- Add the missing large-file `X64` variants of listed functions (e.g., `stat64`, `tmpfile64`) to the list of
  insecure functions.
- Add the `darwin_variants` test binary and an integration test for Apple's variant suffixes.
- Add the `stdcall_stubs` test binary and an integration test for the size of the arguments in 32-bit x86 names.
- Add the `tail_call` test binary and an integration test for call locations at a function's start.

### Changed

- Mark the `linker_messages` suppression as permanent.
- Update dependencies.
- Update documentation.

### Fixed

- Match native ARM64EC functions, whose names IDA 9.5 keeps with their `#` prefix (e.g., `#memcpy`).
- Match functions whose names carry the variant suffixes of Apple's SDK (e.g., `realpath$DARWIN_EXTSN`,
  `stat$INODE64`).
- Match glibc's C99 and C23 redirects (e.g., `__isoc23_sscanf`), including the ELF `.plt` stubs of all library
  aliases and redirects (e.g., `.__isoc23_sscanf`).
- Match 32-bit x86 functions whose names carry the size of their arguments (e.g., `_WinExec@8`).
- Comment also call locations at a function's start (e.g., a wrapper that only tail-calls `free`), which IDA's
  `append_cmt` tagged in the function comment instead.
- Leave comments that are too long for the tag unchanged, with a warning, instead of appending a tag that IDA cuts
  short (IDA keeps at most 1024 bytes of a comment).

### Removed

- Remove redundant entries from the built-in configuration (decorated duplicates and `__isoc99_*` redirects).

## [1.1.0] - 2026-11-02

### Changed

- Update idalib to v0.11.0 to support IDA 9.5.
- Update other dependencies.
- Update documentation.

### Fixed

- Fall back to uncached builds in CI when sccache fails to start.

## [1.0.0] - 2026-10-07

### Added

- Declare Rust 1.88 as the minimum supported Rust version (`rust-version`).
- Add a note to `usage` explaining the `RHABDOMANCER_CONFIG` environment variable.
- Add unit tests for `KnownBadFunctions`, `Priority`, and `PltSegments`.
- Add integration tests for invalid command-line arguments and an empty `RHABDOMANCER_CONFIG` variable.
- Add integration tests for a missing configuration file and a binary without calls to known bad API functions.
- Add an integration test for the priority order of listed bad functions.
- Add regression tests for duplicated call-site lines and for call sites with a user's bookmark or comment.
- Add a regression test for import stubs with a numeric suffix, with a PE test binary.
- Add a regression test for glibc aliases, with a statically linked ARM64 test binary.

### Changed

- **Breaking:** embed the default configuration in the binary, so that it no longer depends on the source tree;
  editing `conf/rhabdomancer.toml` now requires a rebuild, and setting `RHABDOMANCER_CONFIG` selects a custom one
  (an empty value counts as unset).
- **Breaking:** reject configuration files that list the same function under multiple priorities, contain empty
  function names, or contain unknown keys.
- **Breaking:** make `PREFIX` private; the annotation format is now documented in the README.
- Refactor `KnownBadFunctions` to use a single lookup table.
- Cache `.plt` segment address ranges to avoid repeated FFI lookups.
- Fetch each bad function's name only once.
- Refactor `BadFunctions` to use a single ordered map.
- Return marked call location counts instead of updating a shared counter.
- Split `.plt` segment handling and call marking out of `BadFunctions` into `PltSegments` and `CallMarker`.
- Walk XREF chains with `iter::successors` and replace the `BADADDR` sentinel with `Option` combinators.
- Walk each XREF chain fully before the chains of the `.plt` thunks it references (can change the order of
  listed call sites).
- List every stub as a thunk (e.g., PE and Mach-O import stubs), not only those in `.plt` segments.
- Label call locations in library code recognized by IDA with `(lib)` after the address.
- Replace the `config` crate with `toml` to load the configuration file.
- Lowercase error messages, following the Rust API Guidelines.
- Exclude `CLAUDE.md` from the published package.
- Improve code style.
- Improve integration tests.
- Update documentation.
- Update dependencies.

### Fixed

- Remove duplicate `strtrns` entry with medium priority.
- Fix duplicated call-site lines when a `.plt` stub references an import more than once, and harden XREF traversal
  against cyclic `.plt` references in crafted or unusual binaries.
- Keep runs idempotent when a call site already has a bookmark of its own, which previously made
  rhabdomancer re-mark it on every run.
- Match import stubs that IDA names with a numeric suffix (e.g., `memset_0`) and Universal CRT wrappers (e.g.,
  `__o_malloc`), whose calls were missed in PE binaries.
- Match the glibc aliases that IDA may pick over the plain names in statically linked binaries (e.g., `__libc_system`,
  `__GI___snprintf`), whose calls were missed.
- Stop marking instructions that fall through into a bad function (e.g., alignment padding, or a call that never
  returns), which aren't call locations.
- Escape caller function names in the output, since they come from the analyzed binary.

## [0.10.1] - 2026-09-21

### Added

- Display elapsed time in the `run` function.

### Changed

- Update idalib to v0.10.1 and other dependencies.
- Optimize performance in the implementation of `Priority`.
- Move informational messages to `stderr`.
- Use the `--locked` flag for all suitable `cargo` commands.
- Use `CARGO_BIN_NAME` instead of `CARGO_PKG_NAME` for the program name.
- Update documentation.

### Fixed

- Allow linker messages to prevent Windows build from failing.

## [0.10.0] - 2026-07-27

### Changed

- Update idalib to v0.10.0 to support IDA 9.4.
- Update other dependencies.
- Use `AsRef<Path>` bounds for all public functions that take a `Path` argument.
- Enable all clippy restriction lints and fix any resulting issues.
- Add credits section to `README.md`.
- Improve comments.
- Improve CI.

## [0.9.3] - 2026-06-06

### Added

- Add `syscall` and `ioctl` functions to the list of insecure functions.

### Changed

- Refactor verbose loops.
- Update documentation.
- Update dependencies.

## [0.9.2] - 2026-05-31

### Added

- Add integration tests for idempotency and custom configuration.

### Changed

- Use workspace lints and add some lints in the `clippy::restriction` category.
- Improve documentation to address <https://github.com/0xdea/rhabdomancer/issues/1>.
- Update dependencies.
- Fix some zizmor lints and update CI accordingly.
- Update `mozilla-actions/sccache-action` in CI.

### Fixed

- Refactor `traverse_xrefs` and make it iterative to avoid potential stack overflows with large XREF chains.

## [0.9.1] - 2026-04-24

### Changed

- Compatibility release for IDA 9.3sp2.
- Update documentation.
- Update dependencies.

## [0.9.0] - 2026-04-15

### Added

- Add `semver-checks` to GitHub workflows to enforce semantic versioning.

### Changed

- Update idalib to v0.9.0 to support IDA 9.3sp1.
- Update IDA plugin stub and metadata.
- Improve integration tests and documentation.
- Update other dependencies.

### Fixed

- Fix CHANGELOG link in `README.md`.
- Fix doc workflow.

### Security

- Pin action references to hashes and disable credential persistence in GitHub workflows.

## [0.8.1] - 2026-03-14

### Changed

- Update idalib to v0.8.1 to fix Windows cross-compiling [bug](https://github.com/idalib-rs/idalib/issues/60).
- Update other dependencies.
- Update documentation.
- Small stylistic changes.

## [0.8.0] - 2026-02-20

### Added

- Enable some lints in the `clippy::restriction` category.

### Changed

- Refactor configuration file location parsing.
- Improve argument parsing.
- Replace `<no name>`/`<unknown>` with `[no name]`/`[unknown]` to avoid using reserved chars.
- Apply idalib-rust-style guidelines.
- Optimize release profile options.
- Improve doc comments.
- Update links to the idalib-rs repository.
- Update idalib to v0.8.0 and update other dependencies.

## [0.7.6] - 2026-01-30

### Added

- Add the `RHABDOMANCER_CONFIG` environment variable to override the default configuration file location.
- Add `confstr`, `ttyname_r/ptsname_r`, `strfind/strrspn/strtrns`, `fgetws`, `mempcpy/wmempcpy`, `*cftime`, `chdir`,
  `chroot`, `copylist`, `dbm_open`, `dbminit`, `execvP`, `p2open`, `wordexp`, `fmemopen/fattach`, `ftw/nftw`,
  `truncate`, `tmpnam_r`, `umask/ulimit`, `faccessat2`, `cdev_init`, `cuserid`, `inet_*`, `utmp*`, `OemToCharW`,
  `MultiByteToWideChar`, `AddAccessAllowedAce`, and `mbs/wcs` functions to the list of insecure functions.
- Add missing `str*`, `*get*`, `mk*`, `err/warn`, `*spawn*`, `signal`, `rand48`, `WinExec`, `ShellExecute`,
  `CreateProcess`, `LoadLibrary`, and `GetTempFileName` family functions to the list of insecure functions.
- Introduce the `AUTHORS` constant.

### Changed

- Make `Priority` `Copy + Clone` and pass it by value to simplify functions that use it.
- Give `Priority` a stable numeric code and helper methods to format the tag/description.
- Simplify match logic in `find_all`.
- Narrow down positive matches in `is_in_plt`.
- Avoid repeated calls to `normalize_name`.
- Implement a local counter in `BadFunctions`.
- Improve command line parsing, error handling, and usage messages.
- Improve tests and documentation.
- Update copyright notice.
- Update dependencies.

### Fixed

- Refactor `KnownBadFunctions` to find more matches, improve performance, and prevent regex injection.
- Propagate errors in recursive calls to `traverse_xrefs`.
- Explicitly mark thunk functions in output messages.

## [0.7.5] - 2025-12-05

### Changed

- Include `README.md` as the crate documentation to avoid writing it twice.
- Update dependencies.

### Fixed

- Update `urls` in `ida-plugin.json`.

### Removed

- Remove unnecessary `config` crate's default feature flags from `Cargo.toml`.

## [0.7.4] - 2025-11-15

### Fixed

- Update `ida-plugin.json` and add an `ida-plugin-stub.py` as a workaround for
  this [issue](https://github.com/HexRaysSA/ida-hcli/issues/114).

## [0.7.3] - 2025-11-14

### Added

- Add `__isoc99_*scanf` and `_mbs*` family functions to the list of insecure functions.

### Changed

- Update `ida-plugin.json` to comply with the
  new [IDA Plugin Repository](https://hcli.docs.hex-rays.com/reference/packaging-your-existing-plugin/).
- Update dependencies.

## [0.7.2] - 2025-10-13

### Changed

- Improve documentation.
- Update dependencies.

## [0.7.1] - 2025-09-17

### Changed

- Update idalib to v0.7.2 and update other dependencies.

## [0.7.0] - 2025-09-15

### Changed

- Switch to idalib v0.7 and update other dependencies.
- Update documentation.
- Improve output messages.
- Update build and doc GitHub workflows.

## [0.6.2] - 2025-07-18

### Changed

- Update dependencies.

### Fixed

- Update LLVM version in Windows build action.

## [0.6.1] - 2025-06-13

### Added

- Add `ida-plugin.json` for <https://plugins.hex-rays.com/>.

### Changed

- Disable debug info to improve compile time.
- Update dependencies.

## [0.6.0] - 2025-05-23

### Added

- Add contents read permission to build CI.

### Changed

- Switch to idalib v0.6 and update other dependencies.
- Improve documentation.

### Fixed

- Address new clippy lints.

## [0.5.5] - 2025-05-09

### Changed

- Update dependencies.

### Fixed

- Update `sccache-action` version.

## [0.5.4] - 2025-03-29

### Added

- Add `security` category to Cargo.toml.

### Changed

- Refactor the integration test directory structure.
- Update dependencies.

## [0.5.3] - 2025-03-20

### Changed

- Improve documentation.

### Fixed

- Fix typo in documentation.

## [0.5.2] - 2025-03-19

### Changed

- Port to the `windows` family and update documentation.
- Update documentation to clarify LLVM/Clang requirement.
- Update dependencies.

## [0.5.1] - 2025-03-10

### Changed

- Update dependencies.
- Add `missing_docs` lint and improve documentation.
- Avoid generating documentation for private items.
- Improve CI effectiveness and performance.

## [0.5.0] - 2025-03-03

### Changed

- Follow idalib major version from now on.
- Switch to idalib v0.5.1 and update other dependencies.
- Update documentation and add a compatibility matrix.
- Make CI more robust for future IDA SDK updates.

### Removed

- Remove the target file check that is no longer necessary.

## [0.3.5] - 2025-02-28

### Changed

- Bump Rust edition to 2024 and update dependencies and CI.
- Switch to idalib v0.4.1 and update other dependencies.
- Improve error handling.
- Improve CI speed by removing redundant tasks.

## [0.3.4] - 2025-02-24

### Changed

- Update dependencies.
- Improve documentation.

## [0.3.3] - 2025-02-18

### Changed

- Make regex parsing logic more robust.
- Update dependencies.

## [0.3.2] - 2025-02-13

### Changed

- Refactor code to avoid unwrapping Options.
- Update dependencies.
- Improve documentation.

## [0.3.1] - 2025-02-03

### Changed

- Use `UpperHex` in output messages.
- Update dependencies.

## [0.3.0] - 2025-01-17

### Changed

- Disable compilation on non-unix target families.
- Update dependencies.

## [0.2.6] - 2025-01-10

### Changed

- Update dependencies.
- Improve documentation.

## [0.2.5] - 2024-12-20

### Added

- Document Linux as a supported platform and specify that Windows was not tested.

### Changed

- Bump to IDA 9.0.241217 (9.0sp1).
- Switch to idalib v0.4 and update other dependencies.

## [0.2.4] - 2024-12-16

### Changed

- Update dependencies.

### Fixed

- Emit a warning in case the build script cannot find an IDA installation.
- Document the `IDADIR` optional environment variable.

## [0.2.3] - 2024-12-04

### Changed

- Switch to idalib v0.3 and update other dependencies.
- Update doc workflow to include dependencies.

## [0.2.2] - 2024-11-25

### Added

- Mention the `conf/rhabdomancer.toml` configuration file in the documentation.
- Add a project logo.

### Changed

- Improve output and force IDA to stay quiet via `idalib::force_batch_mode`.

## [0.2.1] - 2024-11-16

### Fixed

- Fix "configuration file not found" error in the [crates.io](https://crates.io/) package.

## [0.2.0] - 2024-11-16

### Added

- Add support for IDA's `bookmarks_t` API that I've contributed to idalib.
- Add support for IDA's search API that I've contributed to idalib (only used in tests).
- Add build and doc GitHub workflows as [documented](https://github.com/idalib-rs/idalib/blob/master/GITHUB-ACTIONS.md)
  in idalib.

### Changed

- Switch to idalib v0.2 and update other dependencies.

### Fixed

- Improve the user experience when opening IDB files thanks to the new license manager API in idalib v0.2.
- Improve custom integration tests using the `bookmarks_t` API and search API.
- Exclude tests that include binary files from the [crates.io](https://crates.io/) package.

## [0.1.1] - 2024-11-08

### Added

- Add integration tests with a custom harness because they must run in the main thread.
- Add instructions for installing via `cargo install` in `README.md` and crate comments.
- Add Markdown links to version tags on release headings in CHANGELOG.

### Changed

- Instruct `cargo doc` to generate documentation also for private items.
- Update dependencies.

### Fixed

- Locally generate documentation that fails to build on docs.rs and host it on GitHub pages.

## [0.1.0] - 2024-11-05

- First release to be published to [crates.io](https://crates.io/).

[unreleased]: https://github.com/0xdea/rhabdomancer/compare/v1.2.1...HEAD
[1.2.1]: https://github.com/0xdea/rhabdomancer/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/0xdea/rhabdomancer/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/0xdea/rhabdomancer/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/0xdea/rhabdomancer/compare/v0.10.1...v1.0.0
[0.10.1]: https://github.com/0xdea/rhabdomancer/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/0xdea/rhabdomancer/compare/v0.9.3...v0.10.0
[0.9.3]: https://github.com/0xdea/rhabdomancer/compare/v0.9.2...v0.9.3
[0.9.2]: https://github.com/0xdea/rhabdomancer/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/0xdea/rhabdomancer/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/0xdea/rhabdomancer/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/0xdea/rhabdomancer/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/0xdea/rhabdomancer/compare/v0.7.6...v0.8.0
[0.7.6]: https://github.com/0xdea/rhabdomancer/compare/v0.7.5...v0.7.6
[0.7.5]: https://github.com/0xdea/rhabdomancer/compare/v0.7.4...v0.7.5
[0.7.4]: https://github.com/0xdea/rhabdomancer/compare/v0.7.3...v0.7.4
[0.7.3]: https://github.com/0xdea/rhabdomancer/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/0xdea/rhabdomancer/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/0xdea/rhabdomancer/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/0xdea/rhabdomancer/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/0xdea/rhabdomancer/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/0xdea/rhabdomancer/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/0xdea/rhabdomancer/compare/v0.5.5...v0.6.0
[0.5.5]: https://github.com/0xdea/rhabdomancer/compare/v0.5.4...v0.5.5
[0.5.4]: https://github.com/0xdea/rhabdomancer/compare/v0.5.3...v0.5.4
[0.5.3]: https://github.com/0xdea/rhabdomancer/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/0xdea/rhabdomancer/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/0xdea/rhabdomancer/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/0xdea/rhabdomancer/compare/v0.3.5...v0.5.0
[0.3.5]: https://github.com/0xdea/rhabdomancer/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/0xdea/rhabdomancer/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/0xdea/rhabdomancer/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/0xdea/rhabdomancer/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/0xdea/rhabdomancer/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/0xdea/rhabdomancer/compare/v0.2.6...v0.3.0
[0.2.6]: https://github.com/0xdea/rhabdomancer/compare/v0.2.5...v0.2.6
[0.2.5]: https://github.com/0xdea/rhabdomancer/compare/v0.2.4...v0.2.5
[0.2.4]: https://github.com/0xdea/rhabdomancer/compare/v0.2.3...v0.2.4
[0.2.3]: https://github.com/0xdea/rhabdomancer/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/0xdea/rhabdomancer/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/0xdea/rhabdomancer/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/0xdea/rhabdomancer/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/0xdea/rhabdomancer/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/0xdea/rhabdomancer/releases/tag/v0.1.0
