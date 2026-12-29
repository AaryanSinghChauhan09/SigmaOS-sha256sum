# STATUS — SigmaOS-SigmaOS-sha256sum

## State

Implemented. Rust crate `sigmaos-sha256sum` (lib
`sigmaos_sha256sum_lib`) + `sigmaos-sha256sum` CLI binary.

## What works

- Streaming SHA-256 (FIPS 180-4): 64-byte block buffering, message
  schedule, big-endian length padding; arbitrary chunked `update()`.
- CLI: files/stdin hashing, `-b/--binary` (accepted), `-t/--tag`/`-U`
  BSD format, `-c/--check` verification of GNU + BSD tag lines,
  `--help`/`--version`.
- Check mode: per-line `OK`/`FAILED`, improper-format warnings,
  missing-file errors; exit 0/1/2 semantics match GNU.

## Verification

- 14 tests green (7 lib incl. FIPS vectors + million-'a' multi-block
  + boundary lengths; 7 CLI).
- **Live differential**: byte-identical output vs system
  `sha256sum` on 7 files incl. 1 MB random and padding boundaries.
- **Interop**: our `-c` verifies GNU-produced sums; GNU `sha256sum
  -c` verifies our sums and our `--tag` output.
- clippy `-D warnings` clean; fmt clean.

## Known limits

- Text mode (`-t` is tag, not text/binary distinction — on Unix the
  modes are identical anyway).
- No `--ignore-missing`, `--quiet`, `--status`, `--strict`,
  `--zero`, `--warn` options from GNU coreutils.
- Check-mode paths resolve relative to CWD (GNU behavior); no
  check-file-relative resolution.
- Filenames containing newlines/backslashes are not escaped in
  output (GNU uses `\`-escaping; rare edge).

## Next

- GitHub publication pending (repo-create rate limit).
