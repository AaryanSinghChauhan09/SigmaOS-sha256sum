# SigmaOS-sha256sum

SHA-256 checksum tool: streaming hash, --check verify mode, --tag BSD format; GNU sha256sum byte-compatible

**Status:** Beta · stability `beta` · rust · GPL-3.0-or-later

## Component Contract

- **Provides:** `sigmaos-sha256sum`, `sha256sum`
- **Depends on:** none declared
- **Test evidence:** `14 tests green; FIPS vectors; byte-identical vs GNU sha256sum; check-mode interop both directions`
- **Next milestone:** Published; ongoing maintenance

## Overview

SHA-256 checksum tool for SigmaOS — clean-room Rust implementation
of FIPS 180-4 with GNU `sha256sum`-compatible CLI.

## Usage

```sh
sigmaos-sha256sum FILE...          # hash files (or stdin with no args)
sigmaos-sha256sum -                  # hash stdin explicitly
sigmaos-sha256sum --tag FILE...      # BSD-style "SHA256 (name) = hex"
sigmaos-sha256sum -c sums.txt        # verify checksums
```

## Compatibility

- Hash output is byte-identical to GNU `sha256sum` (verified on
  boundary lengths 55/56/64 bytes, 100 KB, 1 MB, and system files).
- `--check` accepts GNU two-space format, `*`-binary marker, and BSD
  `SHA256 (name) = hex` tag lines; checksum files produced by this
  tool verify cleanly under GNU `sha256sum -c` and vice versa.
- Exit codes: 0 success, 1 verification/hash failure, 2 read error.

## Development

```sh
cargo build
cargo test        # FIPS known-answer vectors + CLI tests
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## License

GPL-3.0-or-later. See `LICENSE`.

## See Also

- [Repository](https://github.com/AaryanSinghChauhan09/SigmaOS-sha256sum)
- [README](../README.md) · [AGENTS](../AGENTS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [SigmaOS Fleet Registry](https://github.com/AaryanSinghChauhan09/SigmaOS)
- [SigmaOS Documentation](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki)
