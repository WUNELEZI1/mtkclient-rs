# English-First Output Migration Plan

Status: **tracking document**. The CLI already defaults to `en-US` (see
`src/i18n/mod.rs`), and all source comments are English
(`scripts/check_cjk_comments.py` reports `0` CJK comment segments). The
remaining work is user-visible **runtime strings** that predate the i18n
layer and are hardcoded in Chinese.

## Scope (measured, not guessed)

| Metric | Value |
|---|---|
| Rust source files with CJK string literals | 231 |
| Unique CJK string literals | 2,496 |
| Total CJK literal occurrences | 2,770 |
| `info!/warn!/error!/println!` calls with CJK | 1,074 |
| Existing i18n call sites | 46 |
| English message-table entries (`src/i18n/messages/en.rs`) | 189 |

## Why not a mechanical replacement

A dictionary-based substitution was evaluated and rejected:

- whole-sentence matching covers only **4.3%** of literals;
- word-substitution leaves **83.6%** with residual Chinese and produces
  broken phrases (e.g. `skip 已知failed`, `继续done握手`).

Runtime diagnostics are read by users when something has gone wrong. Mangled
translations would actively harm the professionalism this migration is meant
to improve. Each string must be translated **in context**, preserving every
`{}` / `{e}` / `{:?}` placeholder and the surrounding log level.

## Migration method (safe, incremental)

1. **Translate per file, never globally.** Keep one file's diff reviewable.
2. **Prefer routing through i18n** (`tr!` / message table) for user-facing
   messages; leave deep debug logs as plain English literals.
3. **Preserve placeholders exactly.** A dropped `{}` is a compile error; a
   swapped argument is a silent bug. The compiler plus the 768-test suite are
   the safety net.
4. **Verify after each batch**: `cargo test --target x86_64-unknown-linux-gnu`,
   `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`,
   `scripts/check_cjk_comments.py`.
5. **Track residual count** with the command in the next section; the number
   must strictly decrease.

## Measure residual CJK output

```bash
# occurrences in macro calls
grep -rP '(println!|eprintln!|print!|info!|warn!|error!|format!).*[\x{4e00}-\x{9fff}]' \
  src --include='*.rs' | wc -l

# unique CJK string literals (Python snippet in the repo docs history)
```

## Priority order (highest user visibility first)

| Batch | Area | Why |
|---|---|---|
| 1 | `src/cmd/help.rs` (80), `src/cmd/guide.rs` (33) | first thing any user reads |
| 2 | `src/cmd/cryptinfo.rs` (44), `src/cmd/xml.rs` (39) | frequently used diagnostics |
| 3 | `src/cmd/io/reboot/command.rs` (38), `src/cmd/detect.rs` (26) | destructive / state-changing ops |
| 4 | `src/ops/fsshell/*`, `src/cmd/io/imgshell.rs` | interactive filesystem outputs |
| 5 | remaining `src/connection`, `src/security`, `src/exploit`, `src/da` | deep logs |

## Acceptance criteria for "output fully English"

- `grep` for CJK in macro calls returns `0`;
- `tr!` call sites cover all user-facing messages added from this point on;
- the six-language i18n tables stay in sync (`en/en-US`, `zh-CN`, `fr`, `ru`, `es`, `ar`);
- all tests, clippy, rustdoc and line-limit gates remain green after every batch.
