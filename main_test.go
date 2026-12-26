package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRunExitCodesAndSummary(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "safe.go"), `package p
import "crypto/sha256"
var _ = sha256.New
`)
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", dir}, &out, &errOut); code != 0 {
		t.Fatalf("safe scan exit code = %d, want 0; stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Files scanned: 1") || !strings.Contains(out.String(), "Findings by algorithm:\n    (none)") ||
		!strings.Contains(out.String(), "Files that failed to parse: 0") {
		t.Fatalf("summary missing from text output:\n%s", out.String())
	}

	vulnDir := t.TempDir()
	writeFile(t, filepath.Join(vulnDir, "vuln.go"), `package p
import "crypto/rsa"
var _ = rsa.GenerateKey
var _ = rsa.SignPSS
`)
	writeFile(t, filepath.Join(vulnDir, "V.sol"), `contract V { function f() public pure returns (address) { return ecrecover(bytes32(0), 0, bytes32(0), bytes32(0)); } }`)
	out.Reset()
	errOut.Reset()
	if code := run([]string{"scan", vulnDir, "--json"}, &out, &errOut); code != 1 {
		t.Fatalf("vulnerable scan exit code = %d, want 1; stderr=%s", code, errOut.String())
	}
	var rep report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, out.String())
	}
	if len(rep.Findings) != 2 || len(rep.Errors) != 0 {
		t.Fatalf("unexpected findings/errors: %+v", rep)
	}
	if rep.Summary.FilesScanned != 2 {
		t.Errorf("files_scanned = %d, want 2", rep.Summary.FilesScanned)
	}
	if rep.Summary.FindingsByAlgorithm["RSA"] != 1 || rep.Summary.FindingsByAlgorithm["ECDSA (secp256k1)"] != 1 {
		t.Errorf("unexpected findings_by_algorithm: %+v", rep.Summary.FindingsByAlgorithm)
	}
	if rep.Summary.FailedToParse == nil || len(rep.Summary.FailedToParse) != 0 {
		t.Errorf("failed_to_parse should be empty array: %+v", rep.Summary.FailedToParse)
	}
	var rsaLines []int
	for _, f := range rep.Findings {
		if f.Algorithm == "RSA" {
			rsaLines = f.Lines
		}
	}
	if len(rsaLines) != 3 || rsaLines[0] != 2 || rsaLines[1] != 3 || rsaLines[2] != 4 {
		t.Errorf("unexpected RSA finding lines: %+v", rep.Findings)
	}

	// Text output should carry the same summary data as JSON.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"scan", vulnDir}, &out, &errOut); code != 1 {
		t.Fatalf("text scan exit code = %d, want 1", code)
	}
	text := out.String()
	for _, want := range []string{"Files scanned: 2", "RSA: 1", "ECDSA (secp256k1): 1", "Files that failed to parse: 0", "vuln.go:2, 3, 4: [high] RSA"} {
		if !strings.Contains(text, want) {
			t.Errorf("text output missing %q:\n%s", want, text)
		}
	}

	brokenDir := t.TempDir()
	writeFile(t, filepath.Join(brokenDir, "broken.go"), "package p\nfunc (")
	writeFile(t, filepath.Join(brokenDir, "vuln.go"), `package p
import "crypto/rsa"
var _ = rsa.GenerateKey
`)
	out.Reset()
	errOut.Reset()
	if code := run([]string{"scan", brokenDir, "--json"}, &out, &errOut); code != 2 {
		t.Fatalf("parse-error scan exit code = %d, want 2", code)
	}
	rep = report{}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, out.String())
	}
	if len(rep.Errors) != 1 || len(rep.Findings) != 1 {
		t.Fatalf("expected one reported parse error and one remaining finding, got %+v", rep)
	}
	if len(rep.Summary.FailedToParse) != 1 || !strings.HasSuffix(rep.Summary.FailedToParse[0], "broken.go") {
		t.Fatalf("unexpected failed_to_parse summary: %+v", rep.Summary)
	}
	if rep.Summary.FilesScanned != 2 || rep.Summary.FindingsByAlgorithm["RSA"] != 1 {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"scan", brokenDir}, &out, &errOut); code != 2 {
		t.Fatalf("text parse-error scan exit code = %d, want 2", code)
	}
	if !strings.Contains(out.String(), "Files that failed to parse: 1") || !strings.Contains(out.String(), "broken.go") {
		t.Errorf("text summary should list parse failure:\n%s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"scan"}, &out, &errOut); code != 2 {
		t.Fatalf("missing path exit code = %d, want 2", code)
	}
	if code := run([]string{"scan", filepath.Join(dir, "does-not-exist")}, &out, &errOut); code != 2 {
		t.Fatalf("nonexistent path exit code = %d, want 2", code)
	}
}

func TestRunSkipsDirectories(t *testing.T) {
	dir := t.TempDir()
	goVuln := `package p
import "crypto/rsa"
var _ = rsa.GenerateKey
`
	for _, skipped := range []string{".git", "vendor", "node_modules"} {
		writeFile(t, filepath.Join(dir, skipped, "vuln.go"), goVuln)
	}
	writeFile(t, filepath.Join(dir, "safe.go"), `package p
import "crypto/sha256"
var _ = sha256.New
`)
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", dir, "--json"}, &out, &errOut); code != 0 {
		t.Fatalf("scan exit code = %d, want 0 (skipped dirs should not report); stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if rep.Summary.FilesScanned != 1 {
		t.Errorf("files_scanned = %d, want 1 (skipped dirs excluded)", rep.Summary.FilesScanned)
	}
}

func TestRunQanaryIgnoreFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, ".qanaryignore"), `# generated files
ignored-dir/
*.sol
!keep.sol
`)
	writeFile(t, filepath.Join(dir, "safe.go"), `package p
import "crypto/sha256"
var _ = sha256.New
`)
	writeFile(t, filepath.Join(dir, "ignored-dir", "vuln.go"), `package p
import "crypto/rsa"
var _ = rsa.GenerateKey
`)
	writeFile(t, filepath.Join(dir, "skip.sol"), `contract S { function f() public pure returns (address) { return ecrecover(bytes32(0), 0, bytes32(0), bytes32(0)); } }`)
	writeFile(t, filepath.Join(dir, "keep.sol"), `contract K { function f() public pure returns (address) { return ecrecover(bytes32(0), 0, bytes32(0), bytes32(0)); } }`)

	var out, errOut bytes.Buffer
	if code := run([]string{"scan", dir, "--json"}, &out, &errOut); code != 1 {
		t.Fatalf("scan exit code = %d, want 1; stderr=%s", code, errOut.String())
	}
	var rep report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, out.String())
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Algorithm != "ECDSA (secp256k1)" {
		t.Fatalf("expected only keep.sol finding, got %+v", rep.Findings)
	}
	if rep.Summary.FilesScanned != 2 || rep.Summary.IgnoredFiles != 2 || rep.Summary.IgnoredFindings != 0 {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"scan", dir}, &out, &errOut); code != 1 {
		t.Fatalf("text scan exit code = %d, want 1", code)
	}
	text := out.String()
	for _, want := range []string{"Ignored files: 2", "Ignored findings: 0"} {
		if !strings.Contains(text, want) {
			t.Errorf("text output missing %q:\n%s", want, text)
		}
	}
}

func TestRunInlineIgnoredFindingsCounts(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "ignored.go"), `package p

import "crypto/rsa" // qanary:ignore

// qanary:ignore
var _ = rsa.SignPSS
`)
	writeFile(t, filepath.Join(dir, "partial.go"), `package p

import "crypto/ecdsa"

var _ = ecdsa.SignASN1 // qanary:ignore
var _ = ecdsa.VerifyASN1
`)
	writeFile(t, filepath.Join(dir, "string.go"), `package p

import "crypto/rsa"

var marker = "// qanary:ignore"; var _ = rsa.GenerateKey
`)

	var out, errOut bytes.Buffer
	if code := run([]string{"scan", dir, "--json"}, &out, &errOut); code != 1 {
		t.Fatalf("scan exit code = %d, want 1; stderr=%s", code, errOut.String())
	}
	var rep report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, out.String())
	}
	if len(rep.Findings) != 2 {
		t.Fatalf("expected ECDSA and RSA findings, got %+v", rep.Findings)
	}
	if rep.Summary.FilesScanned != 3 || rep.Summary.IgnoredFiles != 0 || rep.Summary.IgnoredFindings != 1 {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}
	for _, f := range rep.Findings {
		if f.Algorithm == "ECDSA" &&
			(len(f.Lines) != 2 || f.Lines[0] != 3 || f.Lines[1] != 6) {
			t.Errorf("partial ECDSA lines = %v, want [3 6]", f.Lines)
		}
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"scan", dir}, &out, &errOut); code != 1 {
		t.Fatalf("text scan exit code = %d, want 1", code)
	}
	if !strings.Contains(out.String(), "Ignored findings: 1") || !strings.Contains(out.String(), "Ignored files: 0") {
		t.Errorf("text output missing ignored counts:\n%s", out.String())
	}
}

func TestRunJSONFlagBeforePath(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "V.sol"), `contract V { function f() public pure returns (address) { return ecrecover(bytes32(0), 0, bytes32(0), bytes32(0)); } }`)
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", "--json", dir}, &out, &errOut); code != 1 {
		t.Fatalf("scan exit code = %d, want 1", code)
	}
	var rep report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, out.String())
	}
	if len(rep.Findings) != 1 || len(rep.Findings[0].Lines) != 1 || len(rep.Summary.FailedToParse) != 0 {
		t.Fatalf("unexpected JSON report: %+v", rep)
	}
	if !strings.Contains(out.String(), `"suggested_next_step"`) || !strings.Contains(out.String(), `"summary"`) {
		t.Fatalf("JSON output missing expected fields: %s", out.String())
	}
}
