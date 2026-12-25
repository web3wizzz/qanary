package main

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/web3wizzz/qanary/internal/scanner"
)

type scanError struct {
	Path  string `json:"path"`
	Error string `json:"error"`
}

type report struct {
	Findings []scanner.Finding `json:"findings"`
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
			fmt.Fprintf(stdout, "%s:%d: [%s] %s\n", f.File, f.Line, f.Severity, f.Algorithm)
			fmt.Fprintf(stdout, "  reason: %s\n", f.Reason)
			fmt.Fprintf(stdout, "  next: %s\n", f.SuggestedNextStep)
		}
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

func scanPath(root string) (report, error) {
	rep := report{
		Findings: make([]scanner.Finding, 0),
		Errors:   make([]scanError, 0),
	}
	info, err := os.Stat(root)
	if err != nil {
		return rep, err
	}

	addFile := func(path string) {
		if !scanner.SupportedFile(path) {
			return
		}
		data, err := os.ReadFile(path)
		if err != nil {
			rep.Errors = append(rep.Errors, scanError{Path: path, Error: err.Error()})
			return
		}
		findings, err := scanner.Scan(path, data)
		if err != nil {
			rep.Errors = append(rep.Errors, scanError{Path: path, Error: err.Error()})
			return
		}
		rep.Findings = append(rep.Findings, findings...)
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
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Algorithm < b.Algorithm
	})
	sort.Slice(rep.Errors, func(i, j int) bool {
		if rep.Errors[i].Path != rep.Errors[j].Path {
			return rep.Errors[i].Path < rep.Errors[j].Path
		}
		return rep.Errors[i].Error < rep.Errors[j].Error
	})
	return rep, nil
}
