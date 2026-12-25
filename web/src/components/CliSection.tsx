import { useEffect, useRef, useState } from "react";
import type { KeyboardEvent } from "react";
import { Reveal } from "./Reveal";
import { SectionHeading } from "./SectionHeading";

type TabId = "install" | "usage" | "output" | "exit";

interface CliTab {
  id: TabId;
  label: string;
  copyText: string;
}

const tabs: CliTab[] = [
  {
    id: "install",
    label: "Install",
    copyText: "go install github.com/web3wizzz/qanary@latest",
  },
  {
    id: "usage",
    label: "Usage",
    copyText: "qanary scan <path>\nqanary scan <path> --json",
  },
  {
    id: "output",
    label: "Output",
    copyText: `Vault.sol:6: [high] ECDSA (secp256k1)
  reason: ecrecover verifies ECDSA signatures on secp256k1, which relies on the elliptic-curve discrete-logarithm problem that Shor's algorithm can solve, enabling signature forgery or key recovery.
  next: There is no drop-in on-chain post-quantum replacement for ECDSA/ecrecover on EVM chains; plan a protocol-level migration (for example, off-chain post-quantum signatures with an explicit on-chain verification and trust design, or deployment to a post-quantum-capable chain) and review gas and data-availability constraints.
Summary:
  Files scanned: 1
  Findings by algorithm:
    ECDSA (secp256k1): 1
  Files that failed to parse: 0`,
  },
  {
    id: "exit",
    label: "Exit codes",
    copyText: `0  no findings
1  findings reported
2  error (usage, I/O, or parse error)`,
  },
];

const exitCodes = [
  { code: "0", label: "no findings" },
  { code: "1", label: "findings reported" },
  { code: "2", label: "error (usage, I/O, or parse error)" },
];

function TabPanelContent({ tab }: { tab: TabId }) {
  if (tab === "install") {
    return (
      <div>
        <pre
          tabIndex={0}
          aria-label="Install command"
          className="code-scroll overflow-x-auto p-4 text-sm leading-relaxed text-bone sm:p-5"
        >
          <code>{tabs[0].copyText}</code>
        </pre>
        <p className="border-t border-line px-4 py-3 text-xs leading-relaxed text-muted sm:px-5">
          Requires Go 1.22+.
        </p>
      </div>
    );
  }

  if (tab === "usage") {
    return (
      <div>
        <pre
          tabIndex={0}
          aria-label="Usage commands"
          className="code-scroll overflow-x-auto p-4 text-sm leading-relaxed text-bone sm:p-5"
        >
          <code>{tabs[1].copyText}</code>
        </pre>
        <p className="border-t border-line px-4 py-3 text-xs leading-relaxed text-muted sm:px-5">
          Scans <code className="font-mono text-bone">.go</code> and{" "}
          <code className="font-mono text-bone">.sol</code>. Skips{" "}
          <code className="font-mono text-bone">.git</code>,{" "}
          <code className="font-mono text-bone">vendor</code>,{" "}
          <code className="font-mono text-bone">node_modules</code>. Use{" "}
          <code className="font-mono text-bone">--json</code> for machine-readable output.
        </p>
      </div>
    );
  }

  if (tab === "output") {
    return (
      <div>
        <pre
          tabIndex={0}
          aria-label="Example output"
          className="code-scroll max-h-[420px] overflow-y-auto whitespace-pre-wrap break-words p-4 text-sm leading-relaxed text-bone sm:p-5"
        >
          <code>{tabs[2].copyText}</code>
        </pre>
        <p className="border-t border-line px-4 py-3 text-xs leading-relaxed text-muted sm:px-5">
          Human-readable output. <code className="font-mono text-bone">--json</code> returns
          the same findings and summary as JSON.
        </p>
      </div>
    );
  }

  return (
    <div>
      <ul aria-label="Exit codes" className="divide-y divide-line">
        {exitCodes.map(({ code, label }) => (
          <li
            key={code}
            className="flex flex-wrap items-baseline gap-x-4 gap-y-1 px-4 py-3 sm:px-5"
          >
            <span className="w-6 font-mono text-sm font-bold text-canary">{code}</span>
            <span className="text-sm text-bone">{label}</span>
          </li>
        ))}
      </ul>
      <p className="border-t border-line px-4 py-3 text-xs leading-relaxed text-muted sm:px-5">
        A parse or read error takes precedence over findings, so a scan with both exits with{" "}
        <code className="font-mono text-bone">2</code>.
      </p>
    </div>
  );
}

export function CliSection() {
  const [activeTab, setActiveTab] = useState<TabId>("install");
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  const timeoutRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timeoutRef.current !== null) {
        window.clearTimeout(timeoutRef.current);
      }
    };
  }, []);

  const selectTab = (id: TabId) => {
    setActiveTab(id);
    setCopyState("idle");
  };

  const handleCopy = async () => {
    const active = tabs.find((tab) => tab.id === activeTab);
    if (!active) {
      return;
    }
    try {
      await navigator.clipboard.writeText(active.copyText);
      setCopyState("copied");
    } catch {
      setCopyState("failed");
    }
    if (timeoutRef.current !== null) {
      window.clearTimeout(timeoutRef.current);
    }
    timeoutRef.current = window.setTimeout(() => setCopyState("idle"), 2200);
  };

  const handleTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let nextIndex = index;
    if (event.key === "ArrowRight") {
      nextIndex = (index + 1) % tabs.length;
    } else if (event.key === "ArrowLeft") {
      nextIndex = (index - 1 + tabs.length) % tabs.length;
    } else if (event.key === "Home") {
      nextIndex = 0;
    } else if (event.key === "End") {
      nextIndex = tabs.length - 1;
    } else {
      return;
    }
    event.preventDefault();
    const nextTab = tabs[nextIndex];
    selectTab(nextTab.id);
    document.getElementById(`cli-tab-${nextTab.id}`)?.focus();
  };

  const activeLabel = tabs.find((tab) => tab.id === activeTab)?.label ?? "";

  return (
    <section id="cli" aria-labelledby="cli-title" className="border-b border-line py-16 sm:py-20">
      <div className="mx-auto max-w-6xl px-5 sm:px-8">
        <Reveal>
          <SectionHeading index="03" kicker="CLI" id="cli-title" title="Run it locally." />
        </Reveal>

        <Reveal delay={60} className="mt-8">
          <div className="min-w-0 overflow-hidden border border-line bg-coal">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-ink/60 px-3 py-2 sm:px-4">
              <div
                role="tablist"
                aria-label="CLI reference"
                className="flex flex-wrap items-center gap-1"
              >
                {tabs.map((tab, index) => {
                  const isActive = activeTab === tab.id;
                  return (
                    <button
                      key={tab.id}
                      id={`cli-tab-${tab.id}`}
                      type="button"
                      role="tab"
                      aria-selected={isActive}
                      aria-controls={`cli-panel-${tab.id}`}
                      tabIndex={isActive ? 0 : -1}
                      onClick={() => selectTab(tab.id)}
                      onKeyDown={(event) => handleTabKeyDown(event, index)}
                      className={`pressable px-3 py-1.5 font-mono text-[11px] uppercase tracking-[0.12em] ${
                        isActive
                          ? "bg-canary font-bold text-ink"
                          : "text-muted hover:text-bone"
                      }`}
                    >
                      {tab.label}
                    </button>
                  );
                })}
              </div>
              <button
                type="button"
                onClick={handleCopy}
                className="pressable border border-line-strong px-2.5 py-1 font-mono text-[11px] uppercase tracking-[0.12em] text-bone hover:border-canary hover:text-canary"
              >
                {copyState === "copied"
                  ? "Copied"
                  : copyState === "failed"
                    ? "Copy failed"
                    : "Copy"}
              </button>
              <span className="sr-only" role="status" aria-live="polite">
                {copyState === "copied" ? `${activeLabel} copied to clipboard` : ""}
              </span>
            </div>

            {tabs.map((tab) => {
              const isActive = activeTab === tab.id;
              return (
                <div
                  key={tab.id}
                  id={`cli-panel-${tab.id}`}
                  role="tabpanel"
                  aria-labelledby={`cli-tab-${tab.id}`}
                  tabIndex={isActive ? 0 : -1}
                  hidden={!isActive}
                  className="focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-canary"
                >
                  <TabPanelContent tab={tab.id} />
                </div>
              );
            })}
          </div>
        </Reveal>
      </div>
    </section>
  );
}
