//go:build js && wasm

// Command wasm exposes the Qanary scanner to the browser demo. It compiles the
// same internal/scanner package used by the CLI and registers a single global
// function, qanaryScan(filename, source), which returns a JSON result.
package main

import (
	"encoding/json"
	"fmt"
	"syscall/js"

	"github.com/web3wizzz/qanary/internal/scanner"
)

type scanResult struct {
	Findings []scanner.Finding `json:"findings"`
	Error    string            `json:"error,omitempty"`
}

func main() {
	js.Global().Set("qanaryScan", js.FuncOf(scan))
	// Keep the Go runtime alive so registered callbacks remain callable.
	select {}
}

func scan(_ js.Value, args []js.Value) (result any) {
	defer func() {
		if r := recover(); r != nil {
			result = encodeResult(scanResult{
				Findings: []scanner.Finding{},
				Error:    fmt.Sprintf("scanner panic: %v", r),
			})
		}
	}()

	if len(args) < 2 {
		return encodeResult(scanResult{
			Findings: []scanner.Finding{},
			Error:    "qanaryScan expects (filename, source)",
		})
	}

	filename := args[0].String()
	source := args[1].String()
	findings, err := scanner.Scan(filename, []byte(source))
	res := scanResult{Findings: findings}
	if res.Findings == nil {
		res.Findings = []scanner.Finding{}
	}
	if err != nil {
		res.Error = err.Error()
	}
	return encodeResult(res)
}

func encodeResult(res scanResult) string {
	data, err := json.Marshal(res)
	if err != nil {
		return `{"findings":[],"error":"failed to encode scan result"}`
	}
	return string(data)
}
