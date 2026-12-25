# Qanary

Qanary is a small Go CLI that finds quantum-vulnerable asymmetric cryptography in Go and Solidity source code. It uses only the Go standard library, and its detection logic lives in `internal/scanner` so it can later be compiled to WebAssembly.

## Build and run

```sh
go build ./...
go run . scan <path>
go run . scan <path> --json
```

`<path>` may be a file or a directory. Directories named `.git`, `vendor`, and `node_modules` are skipped.

Example human-readable output:

```text
contracts/Vault.sol:42: [high] ECDSA (secp256k1)
  reason: ecrecover verifies ECDSA signatures on secp256k1, which relies on ...
  next: There is no drop-in on-chain post-quantum replacement for ECDSA/ecrecover ...

Summary:
  Files scanned: 1
  Findings by algorithm:
    ECDSA (secp256k1): 1
  Files that failed to parse: 0
```

For Go, all lines for one algorithm in a file (its import line and every use) are grouped into a single finding. The line list is comma-separated in text output, for example `main.go:5, 12, 19: [high] RSA`.

With `--json`, stdout contains the same findings and summary as a JSON object:

```json
{
  "findings": [
    {
      "file": "main.go",
      "lines": [5, 12, 19],
      "algorithm": "RSA",
      "severity": "high",
      "reason": "...",
      "suggested_next_step": "..."
    }
  ],
  "summary": {
    "files_scanned": 1,
    "findings_by_algorithm": {
      "RSA": 1
    },
    "failed_to_parse": []
  },
  "errors": []
}
```

Files that cannot be parsed are listed in `summary.failed_to_parse` (and `errors`); in text mode they appear in the summary and as errors on stderr. Scanning continues for the remaining files. `files_scanned` counts supported source files encountered, including files that failed to parse. `findings_by_algorithm` counts reported findings (not source lines).

### Exit codes

| Code | Meaning |
| ---- | ------- |
| `0` | No findings |
| `1` | One or more findings |
| `2` | Error (usage, I/O, or parse error) |

A parse/read error takes precedence over findings, so a scan with both exits with `2`.

## Website

The site in `web/` is built with React, Tailwind CSS, Vite, and TypeScript. Its build script compiles `cmd/wasm` (which wraps `internal/scanner`) to WebAssembly and copies `wasm_exec.js` from the installed Go toolchain.

```sh
cd web
npm install
npm run build   # compiles WASM, type-checks, and builds web/dist
npm run dev     # builds WASM and starts the Vite dev server
```

The live demo scans Go and Solidity snippets locally in the browser; code is not uploaded.

## Detection

### Go

Go files are parsed with `go/parser` and inspected with `go/ast`. Qanary reports one finding per algorithm per file, collecting the import line and all selector use lines. It covers imports and uses of:

- `crypto/rsa`
- `crypto/ecdsa`
- `crypto/ecdh`
- `crypto/ed25519`
- `crypto/elliptic`
- `golang.org/x/crypto/curve25519`
- `golang.org/x/crypto/secp256k1` and common `secp256k1`/`btcec` packages (`github.com/decred/dcrd/dcrec/secp256k1` variants, `github.com/btcsuite/btcd/btcec` variants)

Unused and blank (`_`) imports are reported too (their finding has only the import line). Import aliases are resolved.

Suggestions reflect the detected use:

- Signing or verification (`Sign*`, `Verify*`, `Recover*`, etc.): migrate to **ML-DSA or SLH-DSA**.
- Encryption or key exchange (`Encrypt*`, `Decrypt*`, ECDH, X25519, etc.): migrate to **ML-KEM (hybrid)**.
- Unclear use (import only, blank import, key generation, or an unclassified call): the suggestion explicitly says the use is unclear and covers both migration paths. If a file has both signing and key-exchange uses, both recommendations are included.

### Solidity

Solidity files are lexed after removing comments and string literals, so occurrences in comments or strings are ignored. Qanary reports:

- `ecrecover(...)`
- `ECDSA.recover(...)`
- Calls to the BN254/alt_bn128 precompiles `0x06` (ECADD), `0x07` (ECMUL), and `0x08` (ECPAIRING), including `address(0x06).call/staticcall/delegatecall(...)`, inline-assembly `call`/`staticcall`/`delegatecall` arguments, and named address constants initialized to those precompile addresses.

Suggestions describe protocol-level migration options and explicitly note that no drop-in on-chain post-quantum replacement exists on EVM chains; they do not claim a drop-in replacement is available.

## Limitations

- Only `.go` and `.sol` files are scanned.
- Solidity is handled with a lightweight lexer, not a full parser. It does not validate Solidity syntax, perform type/alias resolution, or follow imported libraries.
- Solidity detection covers direct precompile addresses, inline-assembly call arguments, and `address constant`/`address immutable` declarations. Precompile addresses stored in ordinary local variables or computed at runtime are not tracked, and wrapper libraries that hide `ecrecover`/`ECDSA.recover` behind other names are not detected.
- Go analysis is syntactic. It detects imports/uses of the listed packages and does not track values through wrappers, interfaces, reflection, or build tags. Function-use classification is name-based, so calls whose names do not clearly indicate signing/verification or encryption/key exchange are reported as unclear.
- The listed packages are flagged because they implement RSA, finite-field/elliptic-curve, or specific curve cryptography. Qanary does not attempt to detect every possible post-quantum concern (such as symmetric key sizes or protocol-level risks), and a clean scan does not prove quantum resistance.
- Severity is reported as `high` for all findings.
