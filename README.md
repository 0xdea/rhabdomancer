# rhabdomancer

[![](https://img.shields.io/github/stars/0xdea/rhabdomancer.svg?style=flat&color=yellow)](https://github.com/0xdea/rhabdomancer)
[![](https://img.shields.io/crates/v/rhabdomancer?style=flat&color=green)](https://crates.io/crates/rhabdomancer)
[![](https://img.shields.io/crates/d/rhabdomancer?style=flat&color=red)](https://crates.io/crates/rhabdomancer)
[![](https://img.shields.io/badge/ida-9.5-purple)](https://hex-rays.com/ida-pro)
[![](https://img.shields.io/badge/mastodon-%40raptor-blue.svg)](https://infosec.exchange/@raptor)
[![build](https://img.shields.io/github/actions/workflow/status/0xdea/rhabdomancer/build.yml?label=build)](https://github.com/0xdea/rhabdomancer/actions/workflows/build.yml)
[![doc](https://img.shields.io/docsrs/rhabdomancer)](https://docs.rs/rhabdomancer)

> "The road to exploitable bugs is paved with unexploitable bugs."
>
> -- Mark Dowd

Rhabdomancer is a blazing-fast IDA headless plugin that locates calls to potentially insecure API functions in
a binary file. Auditors can backtrace from these candidate points to find pathways allowing access to untrusted input.

![](https://raw.githubusercontent.com/0xdea/rhabdomancer/master/.img/screen01.png)

## Features

- Blazing-fast, headless user experience courtesy of IDA 9.x and idalib-rs Rust bindings.
- Support for C/C++ binary targets compiled for any architecture implemented by IDA.
- Bad API function call locations are printed to stdout and marked in the IDB.
  - Call locations in library code recognized by IDA (e.g., a statically linked runtime matched by FLIRT signatures) are
    labeled `(lib)`.
  - Calls through stubs (e.g., the `.plt` entries of ELF binaries or the import stubs of PE and Mach-O binaries,
    listed as thunks) are traced back to their callers.
  - In ELF binaries, a function is deliberately listed twice with the same call locations: once as its `.plt` stub
    (marked as thunk) and once as its import. Each call location is marked only once in the IDB.
- Known bad API functions are grouped in tiers of badness to help prioritize the audit work.
  - [BAD 0] High priority - Functions that are generally considered insecure.
  - [BAD 1] Medium priority - Interesting functions that should be checked for insecure use cases.
  - [BAD 2] Low priority - Code paths involving these functions should be carefully checked.
- The list of known bad API functions is built in and can be easily customized with a configuration file based on
  `conf/rhabdomancer.toml`.
- Function names are matched without these decorations: the `#` marking native ARM64EC functions (e.g., `#memcpy`),
  the variant suffixes of Apple's SDK (e.g., `realpath$DARWIN_EXTSN`, `stat$INODE64`), the size of the arguments
  that 32-bit x86 calling conventions append (e.g., `_WinExec@8`), leading dots and underscores (e.g., `_strcpy`), the
  prefixes of library aliases and redirects (e.g., `__o_malloc` in the Universal CRT, `__libc_system`,
  `__GI___snprintf`, `_IO_fwrite`, and `__isoc23_sscanf` in glibc, also in ELF `.plt` stubs such as
  `.__isoc23_sscanf`), and, for stubs and such aliases only, the numeric suffix that IDA appends to names already in
  use (e.g., `memset_0`). In custom configurations, a leading `#`, Apple's variant suffixes, the size of the arguments,
  dots, and underscores are ignored as well, and each name may be listed under one priority only.

> [!NOTE]
> Fortified functions (e.g., `__strcpy_chk`, used instead of `strcpy` when building with `_FORTIFY_SOURCE`) are
> deliberately not matched, since they are the checked variants of the listed functions. The exception is the
> fortified `printf` family (e.g., `__printf_chk`, `__snprintf_chk`, `__syslog_chk`), listed with low priority and
> labeled with their own names (e.g., `[BAD 2] printf_chk`): their checks prevent buffer overflows and reject `%n` in
> writable format strings, but not format string bugs such as information leaks through `%p` or `%s`. To also mark
> the calls to other fortified functions, add them explicitly to a custom configuration (e.g., `"__strcpy_chk"` with
> the same priority as `strcpy`). The same works for other redirected names that rhabdomancer doesn't map to their
> base function yet (e.g., `"__xstat"` for `stat`): they are matched by name, and labeled with it once normalized
> (e.g., `[BAD 2] xstat`).

## Articles

- <https://hex-rays.com/blog/divining-vulnerabilities-contributor-program>
- <https://hex-rays.com/blog/streamlining-vulnerability-research-idalib-rust-bindings>
- <https://hnsecurity.it/blog/streamlining-vulnerability-research-with-ida-pro-and-rust>

## See also

- <https://github.com/0xdea/ghidra-scripts/blob/main/Rhabdomancer.java>
- <https://docs.hex-rays.com/release-notes/9_0#headless-processing-with-idalib>
- <https://github.com/idalib-rs/idalib>
- <https://books.google.it/books/about/The_Art_of_Software_Security_Assessment.html>

## Installing

The easiest way to get the latest release is via [crates.io](https://crates.io/crates/rhabdomancer):

1. Download, install, and configure IDA (see <https://hex-rays.com/ida-pro>).
2. Install LLVM/Clang (see <https://rust-lang.github.io/rust-bindgen/requirements.html>).
3. On Linux/macOS, install as follows:
   ```sh
   export IDADIR=/path/to/ida # if not set, the build script will check common locations
   cargo install rhabdomancer --locked
   ```
   On Windows, instead, use the following commands:
   ```powershell
   $env:LIBCLANG_PATH="\path\to\clang+llvm\bin"
   $env:PATH="\path\to\ida;$env:PATH"
   $env:IDADIR="\path\to\ida" # if not set, the build script will check common locations
   cargo install rhabdomancer --locked
   ```

## Compiling

Alternatively, you can build from [source](https://github.com/0xdea/rhabdomancer):

1. Download, install, and configure IDA (see <https://hex-rays.com/ida-pro>).
2. Install LLVM/Clang (see <https://rust-lang.github.io/rust-bindgen/requirements.html>).
3. On Linux/macOS, compile as follows:
   ```sh
   git clone --depth 1 https://github.com/0xdea/rhabdomancer
   cd rhabdomancer
   export IDADIR=/path/to/ida # if not set, the build script will check common locations
   cargo build --release --locked
   ```
   On Windows, instead, use the following commands:
   ```powershell
   git clone --depth 1 https://github.com/0xdea/rhabdomancer
   cd rhabdomancer
   $env:LIBCLANG_PATH="\path\to\clang+llvm\bin"
   $env:PATH="\path\to\ida;$env:PATH"
   $env:IDADIR="\path\to\ida" # if not set, the build script will check common locations
   cargo build --release --locked
   ```

## Usage

1. Make sure IDA is properly configured with a valid license.
2. Optionally customize the list of known bad API functions: copy
   [`conf/rhabdomancer.toml`](https://github.com/0xdea/rhabdomancer/blob/master/conf/rhabdomancer.toml) (pick the tag
   that matches your installed version for its exact built-in list), edit the copy, and set the `RHABDOMANCER_CONFIG`
   environment variable to its path. The file must define the `high`, `medium`, and `low` arrays, and no other keys.
   Otherwise, the built-in list is used, which is embedded in the binary at build time from `conf/rhabdomancer.toml`
   (editing that file requires a rebuild).
3. Make sure the `IDADIR` environment variable is set if your IDA installation is in a non-standard location.
4. Run as follows:
   ```sh
   rhabdomancer <binary_file>
   ```
   Any existing `.i64` IDB file will be updated; otherwise, a new IDB file will be created.
5. Open the resulting `.i64` IDB file with IDA.
6. Select `View` > `Open subviews` > `Bookmarks`
7. Enjoy your results conveniently collected into an IDA window.

> [!NOTE]
> Rhabdomancer also adds comments at marked call locations. Both bookmarks and comments are tagged as
> `[BAD n] <function_name>`, where `n` is the priority tier (0 = high, 1 = medium, 2 = low), so that scripts can
> search IDBs for them. This format is stable across releases.

## Compatibility

Only the latest IDA release is officially supported, but older versions may work as well. The following table
summarizes the latest compatible release for each IDA version:

| IDA version | Latest compatible release |
| ----------- | ------------------------- |
| v9.0.240925 | v0.2.4                    |
| v9.0.241217 | v0.3.5                    |
| v9.1.250226 | v0.6.2                    |
| v9.2.250908 | v0.7.6                    |
| v9.3.260213 | v0.8.1                    |
| v9.3.260327 | v0.9.0                    |
| v9.3.260421 | v0.9.3                    |
| v9.4.260714 | v1.0.0                    |
| v9.4.260915 | v1.0.0                    |
| v9.5.261026 | current release           |

Tested on Ubuntu Linux 24.04 (x86_64 and ARM64), macOS 26 Tahoe (ARM64), and Windows 11 (x86_64 and ARM64).

> [!NOTE]
> Check the [idalib-rs](https://github.com/idalib-rs/idalib) documentation for additional information.

## Credits

This project's development has been supported by the following organizations:

- [HN Security](https://hnsecurity.it)
- [Hex-Rays](https://hex-rays.com) via their [Contributor Program](https://hex-rays.com/contributor-program)

## Changelog

- [CHANGELOG.md](https://github.com/0xdea/rhabdomancer/blob/master/CHANGELOG.md)

## TODO

- Further enrich the known bad API function list (see <https://github.com/0xdea/semgrep-rules>).
- Match more redirected names: the stat family in binaries built against glibc before 2.33 (e.g., `__xstat`), the
  64-bit `time_t` variants on 32-bit targets (e.g., `__stat64_time64`, `__ioctl_time64`), and NetBSD's renamed
  functions (e.g., `__stat50`).
- Follow direct calls through the import address table (e.g., `call [__imp_X]` from `__declspec(dllimport)`
  declarations).
- Follow calls through thunks outside `.plt` segments (e.g., MSVC incremental-linking `j_` thunks).
- Implement serialized output to facilitate automated parsing and analysis.
- Consider skipping marking call locations in library code recognized by IDA (now only labeled `(lib)`).
- Allow choosing which architecture to analyze in universal (fat) Mach-O binaries, since IDA picks one in batch mode
  (blocked by an IDA 9.5 bug, see <https://github.com/idalib-rs/idalib/issues/97>).
- Implement a basic ruleset in the style of [VulFi](https://github.com/Accenture/VulFi)
  and [VulnFanatic](https://github.com/Martyx00/VulnFanatic).
