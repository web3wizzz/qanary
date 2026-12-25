export type Language = "go" | "solidity";

export interface Finding {
  file: string;
  lines: number[];
  algorithm: string;
  severity: string;
  reason: string;
  suggested_next_step: string;
}

export interface ScanResult {
  findings: Finding[];
  error?: string;
}

interface GoRuntime {
  importObject: WebAssembly.Imports;
  run(instance: WebAssembly.Instance): Promise<void>;
}

type GoConstructor = new () => GoRuntime;

declare global {
  interface Window {
    Go?: GoConstructor;
    qanaryScan?: (filename: string, source: string) => string;
  }
}

let goRuntimePromise: Promise<void> | null = null;
let scannerPromise: Promise<void> | null = null;

function loadGoRuntime(): Promise<void> {
  if (typeof window.Go === "function") {
    return Promise.resolve();
  }
  if (!goRuntimePromise) {
    goRuntimePromise = new Promise<void>((resolve, reject) => {
      const script = document.createElement("script");
      script.src = `${import.meta.env.BASE_URL}wasm/wasm_exec.js`;
      script.async = true;
      script.dataset.qanaryWasmExec = "true";
      script.onload = () => {
        if (typeof window.Go === "function") {
          resolve();
        } else {
          goRuntimePromise = null;
          reject(new Error("wasm_exec.js loaded but did not provide the Go runtime."));
        }
      };
      script.onerror = () => {
        goRuntimePromise = null;
        reject(new Error("Could not load wasm_exec.js from the WebAssembly build output."));
      };
      document.head.appendChild(script);
    });
  }
  return goRuntimePromise;
}

function waitForScanner(timeoutMs = 10000): Promise<void> {
  return new Promise((resolve, reject) => {
    const started = Date.now();

    const check = () => {
      if (typeof window.qanaryScan === "function") {
        resolve();
        return;
      }
      if (Date.now() - started > timeoutMs) {
        reject(new Error("The WebAssembly scanner did not become ready in time."));
        return;
      }
      window.setTimeout(check, 20);
    };

    check();
  });
}

async function initScanner(): Promise<void> {
  await loadGoRuntime();
  const Go = window.Go;
  if (!Go) {
    throw new Error("The Go WebAssembly runtime is unavailable.");
  }

  const wasmUrl = `${import.meta.env.BASE_URL}wasm/qanary.wasm`;
  const response = await fetch(wasmUrl);
  if (!response.ok) {
    throw new Error(`Could not fetch the WebAssembly scanner (HTTP ${response.status}).`);
  }

  const go = new Go();
  const bytes = await response.arrayBuffer();
  const { instance } = await WebAssembly.instantiate(bytes, go.importObject);

  void go.run(instance).catch((error: unknown) => {
    console.error("Qanary WebAssembly runtime exited:", error);
  });

  await waitForScanner();
}

export function loadScanner(): Promise<void> {
  if (!scannerPromise) {
    scannerPromise = initScanner().catch((error: unknown) => {
      scannerPromise = null;
      throw error;
    });
  }
  return scannerPromise;
}

export function scanSource(language: Language, source: string): ScanResult {
  const scan = window.qanaryScan;
  if (typeof scan !== "function") {
    throw new Error("The local scanner is not ready yet.");
  }

  const filename = language === "go" ? "snippet.go" : "Contract.sol";
  const raw = scan(filename, source);

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("The scanner returned an unreadable result.");
  }

  if (!parsed || typeof parsed !== "object") {
    throw new Error("The scanner returned an unexpected result.");
  }

  const value = parsed as { findings?: unknown; error?: unknown };
  const findings = Array.isArray(value.findings) ? (value.findings as Finding[]) : [];
  const error =
    typeof value.error === "string" && value.error.length > 0 ? value.error : undefined;

  return { findings, error };
}
