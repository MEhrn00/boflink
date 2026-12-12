# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.0] - 2026-12-11

### Added

- `--force-bof-suffix` option to ensure output file includes a `.bof` extension in the name. (28aa0ae)
- `--[push|pop]-state` options for saving and restoring positional significant option state.
  Behavior follows the existing flags present in MinGW ld and LLVM lld. (cb4a093)
- `--B[static|dynamic]` options for controlling library search behavior. These options
  are for handling the `--static` option passed in GCC/Clang. (0728d59)
- `--trace` option for printing out the paths of input files. (af819dd)

### Changed

- Install script no longer creates `~/.local/libexec/boflink/ld` symlink. This symlink is
  no longer needed. (d318ee8)
- Install script sets up `ld.boflink` symlink for usage with `clang -fuse-ld=boflink ...`. (d318ee8)

## [0.6.3] - 2026-06-16

### Added

- `--color-diagnostics` command line argument for controlling colors in log messages. (0c60713)
- `--error-limit` command line argument for limiting the number of error messages. (2740cb7)
- `--print-gcc-specs` command line argument for printing out a GCC spec file that integrates with boflink. (624c633)

### Changed

- File paths in diagnostic messages are normalized with `..`s removed. (d82e2f8)
- Bumped MSRV to Rust 1.91. (6524b3e)
- Migrated to new command line interface frontend. (e1f1e6c)

### Deprecated

- The `--color` command line option is being deprecated and replaced with `--color-diagnostics`. (646ee7d)
- The `--mingw64`, `--mingw32`, `--ucrt64` and `--ucrt32` command line options are being
  deprecated in favor of using the GCC spec file (`--print-gcc-specs`). (646ee7d)

### Fixed

- Custom API import libraries causing errors when built with MinGW dlltool. (57c7cac)
- Added missing beacon data store symbols to the list of builtin Beacon API symbols. (49610e0)
- Potential infinite loop when parsing COFFs compiled with MSVC. (5cdcb99)

## [0.6.2] - 2026-01-28

### Fixed

- Handling of DLL imported symbols from i386 COFFs. (#45)
  - The i386 underscore '_' prefix should now be added in the proper location.
  - Imports from MinGW now include the stdcall suffix in the symbol name.

## [0.6.1] - 2026-01-22

### Fixed

- Panic at `src/graph/output.rs:607` that would trigger if the size of the output `.bss` section
  was larger than the total size of the output file. (#38)
- CI built release binaries should now include the proper git short hash in `--version` messages
  instead of the placeholder `(unknown)` string. (#39)
- Typo in the `BeaconEnableBeaconGate` embedded Beacon API symbol caused it to not get resolved. (#40)
- COMDAT leaders are now assigned to the correct symbol instead of making all following
  definitions leaders for the group. (2f73fe9)
- Virtual address based relocations were being incorrectly applied as relative relocations
  when appearing in the same section as the target symbol. (00ac4ed)

## [0.6.0] - 2025-11-25

### Added

- The new `BeaconDownload` API symbol released in CS 4.12 is now included in the list of
  builtin Beacon API symbols during symbol resolution. [#34](https://github.com/MEhrn00/boflink/pull/34)

- Basic man page with command line option descriptions.
  This requires the [pandoc](https://pandoc.org/) executable to build. Can be built by running `cargo xtask docs-man`. (71908bd)

### Changed

- Version updates for external dependencies.
  - cpp_demangle 0.4.4 -> 0.5.0 [#31](https://github.com/MEhrn00/boflink/pull/31)
  - zip 5.0.0 -> 6.0.0 [#32](https://github.com/MEhrn00/boflink/pull/32)
  - object 0.37.4 -> 0.38.0 [#33](https://github.com/MEhrn00/boflink/pull/33)


## [0.5.0] - 2025-09-18

### Added

- Support for handling COFF `IMAGE_SYM_CLASS_WEAK_EXTERNAL` symbols (#30).

### Changed

- Demangled C++ symbols in log messages also include the mangled name (1ef0007).

## [0.4.0] - 2025-07-14

### Fixed

- Parsing error when attempting to parse `DATA` imports from legacy MinGW import libraries (#25).

### Added

- Include git commit short hash of built binary in `--version` string (0be92f1).
- Support for demangling C++ symbol names in diagnostic output messages (#24).
- `--warn-unresolved-symbols` flag for reporting unresolved symbols as warnings instead of errors.
  These will show up as regular undefined symbols in the output COFF without any library prefix added (#26).
- `--ignore-unresolved-symbol` flag for allowing select symbols to remain undefined (#27).

## [0.3.1] - 2025-06-28

### Fixed

- Link libraries from the `.drectve` section not being parsed properly (58f0f2d).

## [0.3.0] - 2025-06-27

### Added

- Additional ignored command line arguments for better GCC compatibility (f3d02e2).
- `--no-merge-groups` flag to not merge grouped sections (#19).
- Whole archive linking using `--whole-archive/--no-whole-archive` (#20).
- Debug logging header with the entire command line used to invoke boflink when the `-v/--verbose` flag is passed (e8e8d47).
- Support for including MinGW link library search paths using the `--mingw[64|32]/--ucrt[64|32]` flag (#23).

### Changed

- Relax requirements on undefined external symbols (#18).

## [0.2.0] - 2025-06-09

### Added

- GC sections (`--gc-sections`) support for discarding unreferenced sections (#10).

### Fixed

- Incorrect checksum value calculation for GCC `.rdata$zzz` metadata sections (#7).
- Entrypoint symbol from the command line not being validated (#8).
- Relocations not being applied correctly when compiling with  `-ffunction-sections` (#9).

## [0.1.1] - 2025-06-07

### Added

- Github dependabot.yml configuration file for tracking dependency updates [`d649273`](https://github.com/MEhrn00/boflink/commit/d6492734b6f8df84f0cffebf69ac1522632ce658).
- Enable dependency graph in Github https://github.com/MEhrn00/boflink/network/dependencies.

### Fixed

- Issues with COMMON symbols not being allocated properly (#6).

### Changed

- Update object crate to 0.37.0 (#4).

## [0.1.0] - 2025-05-30

- Initial release

[unreleased]: https://github.com/MEhrn00/boflink/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/MEhrn00/boflink/compare/v0.6.3...v0.7.0
[0.6.3]: https://github.com/MEhrn00/boflink/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/MEhrn00/boflink/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/MEhrn00/boflink/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/MEhrn00/boflink/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/MEhrn00/boflink/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/MEhrn00/boflink/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/MEhrn00/boflink/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/MEhrn00/boflink/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/MEhrn00/boflink/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/MEhrn00/boflink/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/MEhrn00/boflink/releases/tag/v0.1.0
