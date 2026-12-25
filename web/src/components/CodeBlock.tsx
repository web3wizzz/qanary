import { useEffect, useRef, useState } from "react";

interface CodeBlockProps {
  code: string;
  label: string;
}

export function CodeBlock({ code, label }: CodeBlockProps) {
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  const timeoutRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timeoutRef.current !== null) {
        window.clearTimeout(timeoutRef.current);
      }
    };
  }, []);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopyState("copied");
    } catch {
      setCopyState("failed");
    }
    if (timeoutRef.current !== null) {
      window.clearTimeout(timeoutRef.current);
    }
    timeoutRef.current = window.setTimeout(() => setCopyState("idle"), 2200);
  };

  return (
    <div className="min-w-0 border border-line bg-coal">
      <div className="flex items-center justify-between gap-3 border-b border-line px-4 py-2.5">
        <span className="font-mono text-[11px] uppercase tracking-[0.16em] text-muted">
          {label}
        </span>
        <button
          type="button"
          onClick={handleCopy}
          className="pressable border border-line-strong px-2.5 py-1 font-mono text-[11px] uppercase tracking-[0.12em] text-bone hover:border-canary hover:text-canary"
        >
          {copyState === "copied" ? "Copied" : copyState === "failed" ? "Copy failed" : "Copy"}
        </button>
        <span className="sr-only" role="status" aria-live="polite">
          {copyState === "copied" ? `${label} copied to clipboard` : ""}
        </span>
      </div>
      <pre
        tabIndex={0}
        aria-label={`${label} code`}
        className="code-scroll overflow-x-auto p-4 text-sm leading-relaxed text-bone"
      >
        <code>{code}</code>
      </pre>
    </div>
  );
}
