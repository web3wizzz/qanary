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

func TestRunExitCodes(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "safe.go"), `package p
import "crypto/sha256"
var _ = sha256.New
`)
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", dir}, &out, &errOut); code != 0 {
		t.Fatalf("safe scan exit code = %d, want 0; stderr=%s", code, errOut.String())
	}

	vulnDir := t.TempDir()
	writeFile(t, filepath.Join(vulnDir, "vuln.go"), `package p
import "crypto/rsa"
var _ = rsa.GenerateKey
`)
	out.Reset()
	errOut.Reset()
	if code := run([]string{"scan", vulnDir, "--json"}, &out, &errOut); code != 1 {
		t.Fatalf("vulnerable scan exit code = %d, want 1; stderr=%s", code, errOut.String())
	}
	var rep report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, out.String())
	}
	if len(rep.Findings) == 0 || len(rep.Errors) != 0 {
		t.Fatalf("unexpected report: %+v", rep)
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
	if len(rep.Errors) != 1 || len(rep.Findings) == 0 {
		t.Fatalf("expected one reported parse error and remaining findings, got %+v", rep)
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
	if code := run([]string{"scan", dir}, &out, &errOut); code != 0 {
		t.Fatalf("scan exit code = %d, want 0 (skipped dirs should not report); stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
}

func TestRunJSONFlagBeforePath(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "V.sol"), `contract V { function f() public pure returns (address) { return ecrecover(bytes32(0), 0, bytes32(0), bytes32(0)); } }`)
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", "--json", dir}, &out, &errOut); code != 1 {
		t.Fatalf("scan exit code = %d, want 1", code)
	}
	if !strings.Contains(out.String(), `"suggested_next_step"`) {
		t.Fatalf("JSON output missing suggested_next_step: %s", out.String())
	}
}
