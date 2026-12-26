# Qanary

**Find the cryptography that may need protecting before quantum computers arrive.**

[![License](https://img.shields.io/badge/license-Apache--2.0-f8e231)](./LICENSE)
[![Go](https://img.shields.io/badge/Go-1.22+-0a0b08)](https://go.dev/)

Qanary is a small, local security tool for reviewing code written in **Go** or **Solidity**. It looks for commonly used public-key cryptography that powerful quantum computers may eventually be able to break.

<p align="center">
  <img src="./docs/qanary-workflow.svg" alt="Animated diagram showing code being scanned and quantum-risk findings being reported" width="760">
</p>

## Why it matters

Modern cryptography helps protect:

- account and application signatures
- encrypted data and network connections
- cryptocurrency transactions and smart contracts
- blockchain addresses and key exchanges

Today's public-key systems such as RSA and elliptic-curve cryptography rely on difficult math problems. A sufficiently powerful quantum computer could solve those problems much faster, making private keys, signatures, or recorded encrypted traffic vulnerable.

Qanary does not claim that a quantum computer can break your system today. It helps you **find where a migration to quantum-resistant cryptography may be needed**.

## How to use it

### Try it in your browser

The interactive website scans a code snippet directly in your browser. The code stays on your device and is never uploaded.

```sh
cd web
npm install
npm run dev
```

Then open the local address printed by Vite, usually `http://localhost:5173`.

### Scan a project from the terminal

```sh
go install github.com/web3wizzz/qanary@latest
qanary scan ./my-project
```

You can scan a file or a directory:

```sh
qanary scan ./main.go
qanary scan ./contracts
```

Qanary skips `.git`, `vendor`, and `node_modules` directories.

### Ignore findings and files

To ignore a finding, add a `qanary:ignore` comment on the same line or the line above the code in Go or Solidity:

```go
// qanary:ignore
var _ = rsa.SignPSS
```

```solidity
return ecrecover(h, v, r, s); // qanary:ignore
```

The marker must be in an actual comment; `qanary:ignore` inside a string literal does not count. When Qanary groups multiple lines into one finding (for Go algorithms), the finding is ignored only when every line in the group is ignored. If any line is not ignored, the finding stays and reports the remaining lines.

To ignore files or directories, add a `.qanaryignore` file at the scan root. It uses path patterns similar to `.gitignore`, including `*`, `**`, trailing `/` for directories, `#` comments, and `!` negation:

```text
# generated code
generated/
**/mock_*.go
*.sol
!contracts/Keep.sol
```

Ignored findings and ignored files are counted in both text and JSON output.

### Use it in GitHub Actions

Add the Qanary action to a workflow. It builds the scanner from the action's own source and scans the caller's repository:

```yaml
name: Qanary

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: web3wizzz/qanary@v0.2.1
        with:
          path: "."
          fail-on-findings: "true"
```

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | File or directory to scan, relative to the caller's workspace |
| `fail-on-findings` | `true` | Fail the step when findings are reported. Set to `false` to report findings without failing. |

Scan errors (exit code `2`) always fail the step, regardless of `fail-on-findings`.

## Example result

```text
contracts/Vault.sol:42: [high] ECDSA (secp256k1)
  reason: ecrecover verifies an ECDSA signature that relies on an elliptic-curve problem
  next: Plan a protocol-level migration; no drop-in on-chain post-quantum replacement exists

Summary:
  Files scanned: 1
  Ignored files: 0
  Findings by algorithm:
    ECDSA (secp256k1): 1
  Ignored findings: 0
  Files that failed to parse: 0
```

Each result includes:

| Result field | What it means |
| --- | --- |
| **File and line** | Where the cryptography appears |
| **Algorithm** | The public-key technology that was found |
| **Severity** | Current risk level; Qanary currently reports all findings as `high` |
| **Reason** | Why the code may need attention |
| **Next step** | A suggested direction for migration planning |

## What Qanary can find

### Go

- RSA
- ECDSA
- ECDH
- Ed25519
- Elliptic-curve and secp256k1 packages
- Curve25519

### Solidity

- `ecrecover(...)`
- `ECDSA.recover(...)`
- BN254 / alt_bn128 precompile calls at `0x06`, `0x07`, and `0x08`

## Your next step

Qanary is a starting point for a wider migration plan:

1. Confirm that each finding is used in a real security-sensitive flow.
2. Decide whether the finding protects signatures, key exchange, or encrypted data.
3. Review standards-based options such as ML-DSA, SLH-DSA, or ML-KEM.
4. Build a hybrid or staged migration with qualified cryptography and protocol expertise.
5. Re-test and verify compatibility before deploying.

## JSON output

For scripts and CI pipelines:

```sh
qanary scan ./my-project --json
```

The JSON result contains the findings, a summary, and any file errors:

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
    "ignored_files": 0,
    "findings_by_algorithm": {
      "RSA": 1
    },
    "ignored_findings": 0,
    "failed_to_parse": []
  },
  "errors": []
}
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No findings |
| `1` | One or more findings |
| `2` | Usage, file, or parse error |

## Important limitations

Qanary is designed to highlight likely areas of concern, not provide a complete quantum-security audit.

- It checks only `.go` and `.sol` files.
- It uses code patterns rather than understanding every wrapper or indirect call.
- Solidity support is a lightweight scan, not a full Solidity compiler.
- Some precompile addresses stored in runtime variables may not be detected.
- Wrapper libraries may hide cryptography behind custom function names.
- It does not check every possible risk, such as symmetric-key sizes or protocol design.
- A clean scan does **not** prove that code is quantum-safe.

## Build and develop

The core scanner is written in Go and can later be compiled to WebAssembly.

```sh
go build ./...
go run . scan ./path
go run . scan ./path --json
```

Build or run the website:

```sh
cd web
npm install
npm run build
npm run dev
```

The browser demo runs the same scanner locally through WebAssembly.

## Contributing

Contributions are welcome. Good areas include:

- new cryptography patterns
- cleaner migration guidance
- Go and Solidity test coverage
- browser experience improvements
- documentation and translations

Before contributing, run:

```sh
go test ./...
cd web
npm run build
```

## License

Released under the [Apache-2.0 License](./LICENSE).
