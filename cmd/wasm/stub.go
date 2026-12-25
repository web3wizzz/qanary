//go:build !js || !wasm

// Package main is a stub so native builds such as `go build ./...` succeed.
// The WebAssembly entry point lives in main.go under the js && wasm build tag.
package main

func main() {}
