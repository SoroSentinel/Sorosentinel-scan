![SoroSentinel Scan Banner](media/sorosentinel-scan.jpg)

# SoroSentinel Scan

[![CI](https://github.com/SoroSentinel/Sorosentinel-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/SoroSentinel/Sorosentinel-scan/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/SoroSentinel/Sorosentinel-scan/badge)](https://scorecard.dev/viewer/?uri=github.com/SoroSentinel/Sorosentinel-scan)
[![Docs](https://img.shields.io/badge/docs-GitHub_Pages-blue.svg)](https://sorosentinel.github.io/Sorosentinel-intel/)
![Rust](https://img.shields.io/badge/Rust-1.98-DEA584?logo=rust)
![Stellar](https://img.shields.io/badge/Stellar-Soroban-black)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Scan is a Rust library and CLI that inspects deployed Soroban contract bytecode without running it. It validates the WASM under strict size and count limits, reports capability indicators (the contract can replace its own code, deploy other contracts, call other contracts, ships no interface spec, or claims an interface version older than anything currently deployed) and matches against a known-bad hash list. Intel runs it as a one-shot job in a locked-down container. Output is indicators plus what was not checked, never a verdict.

Part of **SoroSentinel**, security tooling for the Stellar ecosystem. It advises; it never controls the network and never touches private keys.

## Watch it work

[![A 23-second film: the word "execute" struck through, then a ScanReport assembling field by field, then the six codes it always reports](media/sorosentinel-scan.jpg)](media/sorosentinel-scan.mp4)

No contract, module hash or endpoint appears in it — the `wasm_sha256` field is named, never filled, and the three indicators on screen are capability names with their plain-language glosses, not findings about anything deployed. The caps are this repo's own (`crates/scan-core/src/limits.rs`), and only four of them are measured: the `MAX_SPEC_*` caps were set after sampling 61 distinct contract modules across 6000 testnet ledgers, the env-meta shape and the `S-OLD-SDK` floor come from the separate 73-module sample reported under [Fuzz seeds](#fuzz-seeds), and the rest are chosen safety limits, not a ceiling copied from the network. `MAX_MODULE_BYTES` carries a `TODO(verify)` against the network's maximum contract size. Over cap a section is not retained at all rather than truncated. Two of the seven indicators read a module's own claims rather than measuring it, and every SARIF result is `level: none`, because no Scan output is a determination.

Music: ["Business Moves Vol. 12"](https://www.ende.app) by Sascha Ende, used under CC BY 4.0.

## Maintainers

| Maintainer | GitHub | Contact |
|---|---|---|
| Allison | [@Teescom](https://github.com/Teescom) | [GitHub](https://github.com/Teescom) |

## Community

Questions and coordination: [Issues](https://github.com/SoroSentinel/Sorosentinel-scan/issues). Live documentation: [Documentation site](https://sorosentinel.github.io/Sorosentinel-intel/).

## How the pieces fit

| Repo | Language | Role |
|---|---|---|
| [Sorosentinel-intel](https://github.com/SoroSentinel/Sorosentinel-intel) | Go | Evidence, detectors, signals, API, signed snapshot, shared schemas |
| [Sorosentinel-guard](https://github.com/SoroSentinel/Sorosentinel-guard) | TypeScript | Pre-signing transaction analysis SDK for wallets |
| [Sorosentinel-scan](https://github.com/SoroSentinel/Sorosentinel-scan) | Rust | Static triage of deployed Soroban WASM |

Data flows Scan → Intel → signed snapshot/API → Guard. The repos only talk through versioned schemas owned by Intel.

## Status

Minimal library complete. In place: the parser with resource caps, seven indicators, deterministic `ScanReport` JSON validated against Intel's pinned schema, the CLI with SARIF 2.1.0 output (see [Output formats](#output-formats)), a sandbox image (no network, read-only, no capabilities, syscall allowlist, resource limits, timeout) and fuzz targets for every parser path. Two of the seven read a module's own claims rather than measuring it. `S-OLD-SDK` reports the protocol version a module writes in its `contractenvmetav0` section. `S-SEP41-DEVIATION` fires once a module declares three or more of the ten SEP-41 function names — enough to read as a token claim — and the signatures it declares then differ from the interface. The absence of that indicator is not conformance: a module that declares nothing token-like is never compared, and behaviour, events and the meaning of the declared types are examined by neither, so `NC-SEP41-CONFORMANCE` stays in `not_checked` even when it fires. Not built: what AGENTS.md §4 puts outside v1, including the Phase 2 items ADR 0007 has approved as scope (fuzzy similarity, dynamic analysis) — approval of scope is not approval of design, and that work still starts at the Phase 1 exit. The [GitHub Action](#github-action) is the one exception: it was built under written approval dated 2026-12-03, and it is the S-7 CI action rather than Repo Guard (ADR 0003 stays parked).

## Quick start

Prerequisites: Rust via rustup (the toolchain in `rust-toolchain.toml` installs automatically). Docker for the sandbox.

```bash
git clone https://github.com/SoroSentinel/Sorosentinel-scan.git
cd Sorosentinel-scan
make deps
make verify
cargo run -p scan-cli -- path/to/contract.wasm
```

| Command | What it does |
|---|---|
| `make verify` | rustfmt check, clippy `-D warnings`, tests, contract test |
| `make test` | `cargo test` |
| `make test-contract` | Check pinned schema checksums, validate `ScanReport` output against Intel's pinned schema |
| `make action-test` | Test the composite action against a fake scanner and a local release mirror (no network) |
| `make pin-schemas` | Re-pin Intel's schemas at `INTEL_SCHEMAS_TAG` (needs network) |
| `make sandbox` | Build the sandbox image |
| `make fuzz` | Run each fuzz target for `FUZZ_SECONDS` (default 60) |

### Output formats

```bash
cargo run -p scan-cli -- path/to/contract.wasm                 # ScanReport JSON
cargo run -p scan-cli -- path/to/contract.wasm --format sarif  # the same report as SARIF 2.1.0
```

JSON is the default, the complete record, and what Intel consumes. `--format
sarif` renders the same `ScanReport` for code-scanning tools: one run, one
artifact named `<wasm_sha256>.wasm`, one result per indicator and per
`not_checked` code. Informational indicators are SARIF `kind: informational`;
everything else, including the `not_checked` codes, is `kind: review`, and every
result is `level: none` because no Scan output is a determination (§3.3). A rule
carries only its `id`: approved rule text needs an Intel template and a pin,
which this repo does not have yet, so `message.text` is the code plus its
`key=value` facts and nothing else (§5). Failures still exit 1 with
`{"error": "<code>"}` on stderr and no stdout.

`--known-bad-hashes <file>` works with either format.

### GitHub Action

`action/` is a composite action for repositories that build Soroban contracts.
It downloads the release named by `version`, checks the archive against the
release's `SHA256SUMS` and its Sigstore build provenance attestation, scans
every module the `paths` globs match, and writes one SARIF 2.1.0 log. The scan
step opens no network connection; only the download and attestation steps do.

```yaml
permissions:
  contents: read
  security-events: write   # omit and the log is kept as a workflow artifact
steps:
  - uses: actions/checkout@<full commit SHA>
  - uses: SoroSentinel/Sorosentinel-scan/action@<full commit SHA>
    with:
      paths: target/wasm32*/release/*.wasm
```

| Input | Default | What it does |
|---|---|---|
| `version` | `v0.1.0` | Release tag to download and verify. A tag, never `latest`. |
| `paths` | `target/wasm32*/release/*.wasm` | Newline- or comma-separated globs relative to the workspace. `**` matches across directories; `..`, absolute paths and symlinks leaving the workspace are refused. |
| `sarif-file` | `sorosentinel-scan.sarif` | Workspace-relative path of the merged log. |
| `target` | detected | Release triple: `x86_64-unknown-linux-gnu` on Linux x86_64, `aarch64-apple-darwin` on macOS arm64. |
| `known-bad-hashes` | none | Local file of known-bad SHA-256 hashes, one per line. Never fetched. |
| `scan-repository` | `SoroSentinel/Sorosentinel-scan` | Repository publishing the verified release; change only to test a fork's release. |
| `upload-sarif` | `true` | Upload to code scanning, with an artifact fallback. |

Outputs: `sarif-file`, `files-scanned`, `unanalyzable`.

States are explicit. No module matched: the step fails with the pattern and a
build hint, never silently passes. Archive or attestation mismatch: the step
fails before anything is scanned. A module over the 1 MiB cap, or one Scan
rejects, becomes an `SCAN-UNANALYZABLE` SARIF result instead of disappearing.
When the workflow token cannot write `security-events` (pull requests from
forks), the log is uploaded as the `sorosentinel-scan-sarif` artifact and a
notice says so.

The log keeps the CLI's rule: every result is `level: none`, `kind:
informational` for an informational indicator and `kind: review` otherwise,
and a message is the code plus its `key=value` facts, never a sentence. Rules
carry only an id, because approved rule text needs an Intel template and a pin.
`SCAN-UNANALYZABLE` is the action's one addition, and `make action-test`
covers the states above against a fake scanner.

The action was built under written approval dated 2026-12-03 (BUILD_PLAN_3-10,
item #7); it is the S-7 CI action, not Repo Guard, which ADR 0003 keeps parked.

### Fuzz seeds

`make fuzz` builds synthetic WASM seeds from the same byte builders as the unit
tests (`crates/scan-core/tests/fuzz_seeds.rs`) into the gitignored corpus. Real
deployed modules reach parser paths synthetic seeds do not: drop `.wasm` files in
`fuzz/seeds/scan/` and `make fuzz` passes that directory to every WASM target
(`scan`, `parse`, `env_meta`, `spec`). It is gitignored, so downloaded modules are never
committed; check the license of anything you put there.

Fetching real modules is Intel's job, not this repo's: `sorosentinel-intel`
depends on an HTTP client and the Stellar XDR definitions, and `scan-core`
deliberately depends on neither (`wasmparser`, `sha2`, `serde`). From an Intel
checkout:

```sh
go run ./cmd/intel-fuzz-seeds -out ../Sorosentinel-scan/fuzz/seeds/scan -span 5000
```

Measured on testnet on 2026-10-28: 3000 ledgers yielded 73 distinct modules
(1.1 MB), so use a wide `-span`. Deployed contract bytecode is public ledger
data used here only as parser input; it carries no license grant for anything
else, which is why the directory stays gitignored and nothing is committed.

## Repository layout

| Path | What |
|---|---|
| `crates/scan-core/` | Parser, limits, indicators, `ScanReport` |
| `crates/scan-cli/` | `sorosentinel-scan` binary |
| `action/` | Composite GitHub Action: verified download, `SCAN-UNANALYZABLE`/SARIF mapping, tests |
| `sandbox/` | Container image, `run.sh` and the seccomp profile (see `sandbox/README.md`) |
| `intel-schemas/` | Intel's `ScanReport` schema pinned at a tag (generated by `scripts/pin-intel-schemas.sh`; do not edit) |
| `fuzz/` | cargo-fuzz targets and seeds |

## Contributing

Pick an open issue (every issue is labeled by difficulty, type and area; new contributors can start with `good first issue`), comment to be assigned, then follow [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). Every PR must pass `make verify`. AI coding agents must follow [AGENTS.md](AGENTS.md).

## Security

Do not open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md). This code is **not audited**.

## Contributors

[![Contributors](https://contrib.rocks/image?repo=SoroSentinel/Sorosentinel-scan)](https://github.com/SoroSentinel/Sorosentinel-scan/graphs/contributors)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
