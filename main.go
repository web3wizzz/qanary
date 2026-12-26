package main

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/web3wizzz/qanary/internal/scanner"
)

type scanError struct {
	Path  string `json:"path"`
	Error string `json:"error"`
}

type summary struct {
	FilesScanned        int            `json:"files_scanned"`
	IgnoredFiles        int            `json:"ignored_files"`
	FindingsByAlgorithm map[string]int `json:"findings_by_algorithm"`
	IgnoredFindings     int            `json:"ignored_findings"`
	FailedToParse       []string       `json:"failed_to_parse"`
}

type report struct {
	Findings []scanner.Finding `json:"findings"`
	Summary  summary           `json:"summary"`
	Errors   []scanError       `json:"errors"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "Usage: qanary scan <path> [--json]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Find quantum-vulnerable cryptography in Go and Solidity source files.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Exit codes:")
	fmt.Fprintln(w, "  0  no findings")
	fmt.Fprintln(w, "  1  findings reported")
	fmt.Fprintln(w, "  2  error (usage, I/O, or parse error)")
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage(stdout)
		return 0
	}
	if args[0] != "scan" {
		fmt.Fprintf(stderr, "qanary: unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}

	var (
		target  string
		jsonOut bool
	)
	for _, arg := range args[1:] {
		switch {
		case arg == "--json" || arg == "-json":
			jsonOut = true
		case arg == "-h" || arg == "--help":
			usage(stdout)
			return 0
		case strings.HasPrefix(arg, "-") && arg != "-":
			fmt.Fprintf(stderr, "qanary: unknown flag %q\n", arg)
			usage(stderr)
			return 2
		case target == "":
			target = arg
		default:
			fmt.Fprintf(stderr, "qanary: unexpected argument %q\n", arg)
			usage(stderr)
			return 2
		}
	}
	if target == "" {
		fmt.Fprintln(stderr, "qanary: missing scan path")
		usage(stderr)
		return 2
	}

	rep, err := scanPath(target)
	if err != nil {
		fmt.Fprintf(stderr, "qanary: %v\n", err)
		return 2
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "qanary: %v\n", err)
			return 2
		}
	} else {
		for _, f := range rep.Findings {
			fmt.Fprintf(stdout, "%s:%s: [%s] %s\n", f.File, formatLines(f.Lines), f.Severity, f.Algorithm)
			fmt.Fprintf(stdout, "  reason: %s\n", f.Reason)
			fmt.Fprintf(stdout, "  next: %s\n", f.SuggestedNextStep)
		}
		printSummary(stdout, rep.Summary)
		for _, e := range rep.Errors {
			fmt.Fprintf(stderr, "qanary: %s: %s\n", e.Path, e.Error)
		}
	}

	if len(rep.Errors) > 0 {
		return 2
	}
	if len(rep.Findings) > 0 {
		return 1
	}
	return 0
}

func formatLines(lines []int) string {
	parts := make([]string, len(lines))
	for i, line := range lines {
		parts[i] = strconv.Itoa(line)
	}
	return strings.Join(parts, ", ")
}

func printSummary(w io.Writer, s summary) {
	fmt.Fprintln(w, "Summary:")
	fmt.Fprintf(w, "  Files scanned: %d\n", s.FilesScanned)
	fmt.Fprintf(w, "  Ignored files: %d\n", s.IgnoredFiles)
	fmt.Fprintln(w, "  Findings by algorithm:")
	if len(s.FindingsByAlgorithm) == 0 {
		fmt.Fprintln(w, "    (none)")
	} else {
		algorithms := make([]string, 0, len(s.FindingsByAlgorithm))
		for algorithm := range s.FindingsByAlgorithm {
			algorithms = append(algorithms, algorithm)
		}
		sort.Strings(algorithms)
		for _, algorithm := range algorithms {
			fmt.Fprintf(w, "    %s: %d\n", algorithm, s.FindingsByAlgorithm[algorithm])
		}
	}
	fmt.Fprintf(w, "  Ignored findings: %d\n", s.IgnoredFindings)
	fmt.Fprintf(w, "  Files that failed to parse: %d\n", len(s.FailedToParse))
	for _, path := range s.FailedToParse {
		fmt.Fprintf(w, "    %s\n", path)
	}
}

func scanPath(root string) (report, error) {
	rep := report{
		Findings: make([]scanner.Finding, 0),
		Errors:   make([]scanError, 0),
		Summary: summary{
			FindingsByAlgorithm: make(map[string]int),
			FailedToParse:       make([]string, 0),
		},
	}
	info, err := os.Stat(root)
	if err != nil {
		return rep, err
	}

	scanRoot := root
	if !info.IsDir() {
		scanRoot = filepath.Dir(root)
	}
	ignore, err := loadIgnoreFile(scanRoot)
	if err != nil {
		return rep, err
	}

	isIgnoredPath := func(path string) bool {
		rel, err := filepath.Rel(scanRoot, path)
		if err != nil {
			rel = path
		}
		return ignore.ignored(rel, false)
	}

	addFile := func(path string) {
		if !scanner.SupportedFile(path) {
			return
		}
		if isIgnoredPath(path) {
			rep.Summary.IgnoredFiles++
			return
		}
		rep.Summary.FilesScanned++
		data, err := os.ReadFile(path)
		if err != nil {
			rep.Errors = append(rep.Errors, scanError{Path: path, Error: err.Error()})
			return
		}
		result, err := scanner.ScanFile(path, data)
		if err != nil {
			rep.Errors = append(rep.Errors, scanError{Path: path, Error: err.Error()})
			rep.Summary.FailedToParse = append(rep.Summary.FailedToParse, path)
			return
		}
		rep.Findings = append(rep.Findings, result.Findings...)
		rep.Summary.IgnoredFindings += result.IgnoredFindings
	}

	if !info.IsDir() {
		addFile(root)
	} else {
		walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				rep.Errors = append(rep.Errors, scanError{Path: path, Error: err.Error()})
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				switch d.Name() {
				case ".git", "vendor", "node_modules":
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type().IsRegular() {
				addFile(path)
			}
			return nil
		})
		if walkErr != nil {
			return rep, walkErr
		}
	}

	sort.Slice(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		al, bl := 0, 0
		if len(a.Lines) > 0 {
			al = a.Lines[0]
		}
		if len(b.Lines) > 0 {
			bl = b.Lines[0]
		}
		if al != bl {
			return al < bl
		}
		return a.Algorithm < b.Algorithm
	})
	for _, f := range rep.Findings {
		rep.Summary.FindingsByAlgorithm[f.Algorithm]++
	}
	sort.Slice(rep.Errors, func(i, j int) bool {
		if rep.Errors[i].Path != rep.Errors[j].Path {
			return rep.Errors[i].Path < rep.Errors[j].Path
		}
		return rep.Errors[i].Error < rep.Errors[j].Error
	})
	sort.Strings(rep.Summary.FailedToParse)
	return rep, nil
}
