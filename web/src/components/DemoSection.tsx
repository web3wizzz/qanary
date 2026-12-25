import { useEffect, useMemo, useRef, useState } from "react";
import type { CSSProperties, KeyboardEvent, UIEvent } from "react";
import { GO_EXAMPLE, SOLIDITY_EXAMPLE } from "../data/examples";
import type { Finding, Language } from "../lib/scanner";
import { loadScanner, scanSource } from "../lib/scanner";
import { usePrefersReducedMotion } from "../lib/usePrefersReducedMotion";
import { CanaryMark } from "./CanaryMark";
import { Reveal } from "./Reveal";
import { SectionHeading } from "./SectionHeading";

type LoadState =
  | { status: "loading" }
  | { status: "ready" }
  | { status: "error"; message: string };

type ScanState =
  | { kind: "idle" }
  | { kind: "scanning" }
  | { kind: "result"; findings: Finding[]; error?: string; scanId: number };

const examples: Record<Language, string> = {
  go: GO_EXAMPLE,
  solidity: SOLIDITY_EXAMPLE,
};

const filenames: Record<Language, string> = {
  go: "snippet.go",
  solidity: "Contract.sol",
};

const SWEEP_MS = 600;
const LINE_HEIGHT = 24;

function formatLines(lines: number[]): string {
  if (lines.length === 0) {
    return "";
  }
  return lines.length === 1 ? `line ${lines[0]}` : `lines ${lines.join(", ")}`;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "An unknown error occurred.";
}

export function DemoSection() {
  const reducedMotion = usePrefersReducedMotion();
  const [language, setLanguage] = useState<Language>("go");
  const [codeByLanguage, setCodeByLanguage] = useState<Record<Language, string>>({
    go: GO_EXAMPLE,
    solidity: SOLIDITY_EXAMPLE,
  });
  const [loadState, setLoadState] = useState<LoadState>({ status: "loading" });
  const [scanState, setScanState] = useState<ScanState>({ kind: "idle" });
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);
  const [retryNonce, setRetryNonce] = useState(0);

  const gutterInnerRef = useRef<HTMLDivElement>(null);
  const highlightInnerRef = useRef<HTMLDivElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const editorPanelRef = useRef<HTMLDivElement>(null);
  const scanTimerRef = useRef<number | null>(null);
  const scanCounterRef = useRef(0);

  const code = codeByLanguage[language];
  const lineNumbers = useMemo(
    () => Array.from({ length: code.split("\n").length }, (_, i) => i + 1),
    [code],
  );

  const selectedFinding =
    scanState.kind === "result" && selectedIndex !== null
      ? scanState.findings[selectedIndex]
      : undefined;
  const selectedLines = useMemo(
    () => new Set(selectedFinding?.lines ?? []),
    [selectedFinding],
  );

  const findings = scanState.kind === "result" ? scanState.findings : [];
  const hasFindings = scanState.kind === "result" && !scanState.error && findings.length > 0;
  const scanId = scanState.kind === "result" ? scanState.scanId : 0;
  const findingCount = scanState.kind === "result" && !scanState.error ? findings.length : null;

  const cancelPendingScan = () => {
    if (scanTimerRef.current !== null) {
      window.clearTimeout(scanTimerRef.current);
      scanTimerRef.current = null;
    }
  };

  useEffect(() => {
    let cancelled = false;
    setLoadState({ status: "loading" });

    loadScanner()
      .then(() => {
        if (!cancelled) {
          setLoadState({ status: "ready" });
        }
      })
      .catch((error: unknown) => {
        if (!cancelled) {
          setLoadState({ status: "error", message: errorMessage(error) });
        }
      });

    return () => {
      cancelled = true;
    };
  }, [retryNonce]);

  useEffect(() => {
    return () => {
      if (scanTimerRef.current !== null) {
        window.clearTimeout(scanTimerRef.current);
      }
    };
  }, []);

  const syncEditorScroll = (scrollTop: number) => {
    const offset = `translateY(${-scrollTop}px)`;
    if (gutterInnerRef.current) {
      gutterInnerRef.current.style.transform = offset;
    }
    if (highlightInnerRef.current) {
      highlightInnerRef.current.style.transform = offset;
    }
  };

  const resetEditorScroll = () => {
    if (textareaRef.current) {
      textareaRef.current.scrollTop = 0;
    }
    syncEditorScroll(0);
  };

  const updateCode = (next: string) => {
    cancelPendingScan();
    setCodeByLanguage((previous) => ({ ...previous, [language]: next }));
    setScanState({ kind: "idle" });
    setSelectedIndex(null);
  };

  const replaceCode = (next: string) => {
    resetEditorScroll();
    updateCode(next);
  };

  const changeLanguage = (next: Language) => {
    if (next === language) {
      return;
    }
    cancelPendingScan();
    resetEditorScroll();
    setLanguage(next);
    setScanState({ kind: "idle" });
    setSelectedIndex(null);
  };

  const runScan = () => {
    if (
      loadState.status !== "ready" ||
      scanState.kind === "scanning" ||
      code.trim() === ""
    ) {
      return;
    }
    cancelPendingScan();
    setSelectedIndex(null);

    const complete = () => {
      try {
        const result = scanSource(language, code);
        scanCounterRef.current += 1;
        setScanState({
          kind: "result",
          findings: result.findings,
          error: result.error,
          scanId: scanCounterRef.current,
        });
      } catch (error: unknown) {
        setLoadState({ status: "error", message: errorMessage(error) });
        setScanState({ kind: "idle" });
      }
    };

    if (reducedMotion) {
      complete();
      return;
    }

    setScanState({ kind: "scanning" });
    scanTimerRef.current = window.setTimeout(() => {
      scanTimerRef.current = null;
      complete();
    }, SWEEP_MS);
  };

  const handleEditorScroll = (event: UIEvent<HTMLTextAreaElement>) => {
    syncEditorScroll(event.currentTarget.scrollTop);
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
      event.preventDefault();
      runScan();
    }
  };

  const selectFinding = (index: number) => {
    if (scanState.kind !== "result") {
      return;
    }
    if (selectedIndex === index) {
      setSelectedIndex(null);
      return;
    }

    setSelectedIndex(index);
    const finding = scanState.findings[index];
    const firstLine = finding?.lines[0];
    if (firstLine && textareaRef.current) {
      const behavior: ScrollBehavior = reducedMotion ? "auto" : "smooth";
      const targetTop = Math.max(0, (firstLine - 2) * LINE_HEIGHT);
      textareaRef.current.scrollTo({ top: targetTop, behavior });
      editorPanelRef.current?.scrollIntoView({ behavior, block: "nearest" });
    }
  };

  const badgeLabel =
    loadState.status === "loading"
      ? "Loading"
      : loadState.status === "error"
        ? "Unavailable"
        : scanState.kind === "scanning"
          ? "Scanning"
          : scanState.kind === "result" && scanState.error
            ? "Error"
            : findingCount === null
              ? "Ready"
              : `${findingCount} ${findingCount === 1 ? "finding" : "findings"}`;

  const statusText =
    loadState.status === "loading"
      ? "Loading the local scanner."
      : loadState.status === "error"
        ? `Scanner unavailable: ${loadState.message}`
        : scanState.kind === "scanning"
          ? "Scanning."
          : scanState.kind === "result" && scanState.error
            ? "The snippet could not be parsed."
            : scanState.kind === "result"
              ? `${findingCount} ${findingCount === 1 ? "finding" : "findings"} found.`
              : "Ready to scan.";

  const canRun =
    loadState.status === "ready" && scanState.kind !== "scanning" && code.trim() !== "";

  return (
    <section id="demo" aria-labelledby="demo-title" className="border-b border-line py-16 sm:py-20">
      <div className="mx-auto max-w-[1440px] px-5 sm:px-8">
        <Reveal>
          <SectionHeading index="01" kicker="Demo" id="demo-title" title="Scan a snippet." />
        </Reveal>

        <p className="sr-only" role="status" aria-live="polite">
          {statusText}
        </p>

        <Reveal delay={60} className="mt-8">
          <div className="flex items-center gap-3 border border-canary/40 bg-canary/10 px-4 py-3">
            <svg
              viewBox="0 0 24 24"
              className="local-lock h-4 w-4 shrink-0 text-canary"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              aria-hidden="true"
            >
              <rect x="4" y="10" width="16" height="11" rx="2" />
              <path d="M8 10V7a4 4 0 0 1 8 0v3" />
            </svg>
            <p className="text-sm text-bone">
              <strong className="font-semibold text-canary">Local only.</strong> Nothing leaves
              this tab.
            </p>
          </div>
        </Reveal>

        <Reveal delay={110} className="mt-5 grid grid-cols-1 items-start gap-5 lg:grid-cols-[1.2fr_0.8fr]">
          <div ref={editorPanelRef} className="min-w-0 border border-line bg-coal">
            <div className="flex flex-col gap-3 border-b border-line p-4 sm:flex-row sm:items-center sm:justify-between">
              <div
                role="group"
                aria-label="Source language"
                className="inline-flex w-fit border border-line-strong bg-ink p-1"
              >
                {(["go", "solidity"] as const).map((option) => {
                  const isActive = language === option;
                  return (
                    <button
                      key={option}
                      type="button"
                      aria-pressed={isActive}
                      onClick={() => changeLanguage(option)}
                      className={`pressable px-3 py-1.5 font-mono text-xs font-bold uppercase tracking-[0.12em] ${
                        isActive ? "bg-canary text-ink" : "text-muted hover:text-bone"
                      }`}
                    >
                      {option === "go" ? "Go" : "Solidity"}
                    </button>
                  );
                })}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => replaceCode(examples[language])}
                  className="pressable border border-line-strong px-3 py-1.5 font-mono text-[11px] uppercase tracking-[0.12em] text-bone hover:border-canary hover:text-canary"
                >
                  Load example
                </button>
                <button
                  type="button"
                  onClick={() => replaceCode("")}
                  className="pressable border border-line-strong px-3 py-1.5 font-mono text-[11px] uppercase tracking-[0.12em] text-muted hover:border-canary hover:text-canary"
                >
                  Clear
                </button>
                <button
                  type="button"
                  onClick={runScan}
                  disabled={!canRun}
                  className="pressable inline-flex items-center gap-1.5 border border-canary bg-canary px-3 py-1.5 font-mono text-[11px] font-bold uppercase tracking-[0.12em] text-ink hover:bg-canary-bright disabled:cursor-not-allowed disabled:opacity-40"
                >
                  {scanState.kind === "scanning" ? "Scanning" : "Run"}
                  {scanState.kind === "scanning" ? null : (
                    <svg
                      viewBox="0 0 12 12"
                      className="h-2.5 w-2.5"
                      fill="currentColor"
                      aria-hidden="true"
                    >
                      <path d="M2.5 1.5 10 6l-7.5 4.5Z" />
                    </svg>
                  )}
                </button>
              </div>
            </div>

            <div className="flex items-center justify-between border-b border-line bg-ink/60 px-4 py-2 font-mono text-[11px] text-muted">
              <label htmlFor="qanary-source" className="text-canary">
                {filenames[language]}
              </label>
              <span>{code.trim() === "" ? "empty" : `${code.split("\n").length} lines`}</span>
            </div>

            <div className="flex h-[480px] bg-ink/40 sm:h-[600px]">
              <div
                aria-hidden="true"
                className="code-scroll code-editor-text w-14 shrink-0 select-none overflow-hidden border-r border-line bg-ink/60 text-right text-dim"
              >
                <div ref={gutterInnerRef} className="py-4">
                  {lineNumbers.map((line) => (
                    <div
                      key={line}
                      className={`code-gutter-line code-editor-line pr-3 ${
                        selectedLines.has(line) ? "bg-canary/10 text-canary" : ""
                      }`}
                    >
                      {line}
                    </div>
                  ))}
                </div>
              </div>

              <div className="relative min-w-0 flex-1">
                <div
                  aria-hidden="true"
                  className="code-editor-text pointer-events-none absolute inset-0 overflow-hidden"
                >
                  <div ref={highlightInnerRef} className="py-4">
                    {lineNumbers.map((line) => (
                      <div
                        key={line}
                        className={`code-highlight-line code-editor-line ${
                          selectedLines.has(line) ? "code-line-hit" : ""
                        }`}
                      />
                    ))}
                  </div>
                </div>

                <textarea
                  ref={textareaRef}
                  id="qanary-source"
                  value={code}
                  onChange={(event) => updateCode(event.target.value)}
                  onScroll={handleEditorScroll}
                  onKeyDown={handleKeyDown}
                  spellCheck={false}
                  autoCapitalize="off"
                  autoCorrect="off"
                  wrap="off"
                  placeholder="Paste code or load an example."
                  className="code-scroll code-editor-scroll code-editor-text relative z-[1] h-full w-full resize-none overflow-auto whitespace-pre bg-transparent px-4 py-4 text-bone placeholder:text-dim focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-canary"
                />

                {scanState.kind === "scanning" ? (
                  <div className="scan-sweep" aria-hidden="true" />
                ) : null}
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line px-4 py-3 font-mono text-[11px] text-muted">
              <span>
                {loadState.status === "ready"
                  ? "WASM ready"
                  : loadState.status === "loading"
                    ? "Loading…"
                    : "Unavailable"}
              </span>
              <span>Ctrl / ⌘ + Enter</span>
            </div>
          </div>

          <div
            aria-busy={scanState.kind === "scanning"}
            className="flex min-h-[300px] min-w-0 flex-col border border-line bg-panel"
          >
            <div className="flex items-center justify-between gap-3 border-b border-line px-5 py-3.5">
              <div className="flex items-center gap-2.5">
                <CanaryMark
                  key={`${scanId}-${hasFindings ? "hit" : "idle"}`}
                  className="h-6 w-6"
                  react={hasFindings}
                  reactDelay="0.05s"
                  blinkDelay="-2.8s"
                />
                <h3 className="font-mono text-xs uppercase tracking-[0.18em] text-canary">
                  Findings
                </h3>
              </div>
              <span className="border border-line-strong px-2 py-1 font-mono text-[11px] uppercase tracking-[0.12em] text-bone">
                {badgeLabel}
              </span>
            </div>

            <div className="relative flex-1 p-5">
              {loadState.status === "loading" ? (
                <div className="flex items-center gap-3 text-sm text-muted">
                  <span
                    className="h-4 w-4 animate-spin rounded-full border-2 border-line-strong border-t-canary motion-reduce:animate-none"
                    aria-hidden="true"
                  />
                  Loading scanner…
                </div>
              ) : null}

              {loadState.status === "error" ? (
                <div role="alert" className="border border-canary/50 bg-canary/5 p-5">
                  <p className="font-mono text-xs uppercase tracking-[0.16em] text-canary">
                    Scanner unavailable
                  </p>
                  <p className="mt-3 text-sm leading-relaxed text-bone">{loadState.message}</p>
                  <button
                    type="button"
                    onClick={() => setRetryNonce((value) => value + 1)}
                    className="pressable mt-4 border border-canary bg-canary px-4 py-2 text-sm font-bold text-ink hover:bg-canary-bright"
                  >
                    Retry
                  </button>
                </div>
              ) : null}

              {loadState.status === "ready" && scanState.kind === "idle" ? (
                <div className="border border-line-strong bg-ink/50 p-5">
                  <p className="text-sm text-muted">
                    {code.trim() === "" ? (
                      "Paste code or load an example."
                    ) : (
                      <>
                        Press <span className="font-semibold text-bone">Run</span> to scan.
                      </>
                    )}
                  </p>
                </div>
              ) : null}

              {loadState.status === "ready" && scanState.kind === "scanning" ? (
                <div className="relative min-h-[140px] overflow-hidden border border-line-strong bg-ink/50 p-5">
                  <div className="scan-sweep" aria-hidden="true" />
                  <p className="font-mono text-xs uppercase tracking-[0.16em] text-canary">
                    Scanning…
                  </p>
                </div>
              ) : null}

              {loadState.status === "ready" &&
              scanState.kind === "result" &&
              scanState.error ? (
                <div role="alert" className="border border-canary/50 bg-canary/5 p-5">
                  <p className="font-mono text-xs uppercase tracking-[0.16em] text-canary">
                    Could not parse
                  </p>
                  <pre className="code-scroll mt-3 overflow-x-auto whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-bone">
                    {scanState.error}
                  </pre>
                </div>
              ) : null}

              {loadState.status === "ready" &&
              scanState.kind === "result" &&
              !scanState.error &&
              findings.length === 0 ? (
                <div className="border border-line-strong bg-ink/50 p-5">
                  <p className="font-mono text-xs uppercase tracking-[0.16em] text-canary">
                    [ No findings ]
                  </p>
                  <p className="mt-3 text-sm leading-relaxed text-bone">
                    No matching patterns found.
                  </p>
                  <p className="mt-2 text-sm leading-relaxed text-muted">
                    A clean result is not proof of quantum resistance.
                  </p>
                </div>
              ) : null}

              {loadState.status === "ready" &&
              scanState.kind === "result" &&
              !scanState.error &&
              findings.length > 0 ? (
                <>
                  <p className="mb-3 font-mono text-[10px] uppercase tracking-[0.14em] text-dim">
                    Click a finding to highlight its lines
                  </p>
                  <ol
                    tabIndex={0}
                    aria-label="Scan findings"
                    className="code-scroll max-h-[620px] space-y-4 overflow-y-auto pr-1 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-canary"
                  >
                    {findings.map((finding, index) => {
                      const isSelected = selectedIndex === index;
                      return (
                        <li
                          key={`${scanId}-${finding.algorithm}-${finding.lines.join("-")}-${index}`}
                          className="finding-item"
                          style={{ "--finding-delay": `${index * 55}ms` } as CSSProperties}
                        >
                          <button
                            type="button"
                            aria-pressed={isSelected}
                            onClick={() => selectFinding(index)}
                            className={`finding-button block w-full border p-4 text-left ${
                              isSelected
                                ? "border-canary bg-canary/10"
                                : "border-line-strong bg-ink/50"
                            }`}
                          >
                            <span className="flex flex-wrap items-start justify-between gap-3">
                              <span className="flex flex-wrap items-center gap-2">
                                <span className="bg-canary px-2 py-0.5 font-mono text-[10px] font-bold uppercase tracking-[0.14em] text-ink">
                                  {finding.severity}
                                </span>
                                <span className="text-base font-bold leading-snug text-bone">
                                  {finding.algorithm}
                                </span>
                              </span>
                              <span className="font-mono text-[11px] text-muted">
                                {finding.file}
                                {finding.lines.length > 0
                                  ? ` · ${formatLines(finding.lines)}`
                                  : ""}
                              </span>
                            </span>
                            <span className="mt-3 block text-sm leading-relaxed text-bone/90">
                              {finding.reason}
                            </span>
                            <span className="mt-4 block border-l-2 border-canary bg-canary/5 px-4 py-3">
                              <span className="block font-mono text-[10px] uppercase tracking-[0.16em] text-canary">
                                Next step
                              </span>
                              <span className="mt-1.5 block text-sm leading-relaxed text-bone">
                                {finding.suggested_next_step}
                              </span>
                            </span>
                            {isSelected ? (
                              <span className="sr-only">
                                Selected; lines highlighted in the editor.
                              </span>
                            ) : null}
                          </button>
                        </li>
                      );
                    })}
                  </ol>
                </>
              ) : null}
            </div>
          </div>
        </Reveal>
      </div>
    </section>
  );
}
