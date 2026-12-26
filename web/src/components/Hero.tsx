import { useState } from "react";
import type { CSSProperties } from "react";
import { CanaryMark } from "./CanaryMark";

const heroFindings = [
  { location: "main.go:10, 16", algorithm: "RSA", delay: "1.1s" },
  { location: "Vault.sol:42", algorithm: "ECDSA (secp256k1)", delay: "1.32s" },
];

export function Hero() {
  const [runId, setRunId] = useState(0);

  return (
    <section id="top" className="relative overflow-hidden border-b border-line">
      <div className="bg-blueprint pointer-events-none absolute inset-0 opacity-70" aria-hidden="true" />
      <div
        className="pointer-events-none absolute -right-24 top-1/2 h-96 w-96 -translate-y-1/2 rounded-full bg-canary/10 blur-3xl"
        aria-hidden="true"
      />
      <div className="hero-signals pointer-events-none absolute inset-0" aria-hidden="true">
        <span className="hero-signal hero-signal-one" />
        <span className="hero-signal hero-signal-two" />
        <span className="hero-signal hero-signal-three" />
      </div>
      <div className="relative mx-auto grid max-w-6xl grid-cols-1 gap-12 px-5 py-14 sm:px-8 sm:py-20 lg:grid-cols-12 lg:items-center lg:gap-10 lg:py-24">
        <div className="min-w-0 lg:col-span-7">
          <h1 className="text-balance text-5xl font-black leading-[1.24] tracking-[-0.04em] text-bone sm:text-6xl lg:text-7xl">
            Find <span className="highlight-canary">quantum-vulnerable</span> cryptography in Go
            and Solidity.
          </h1>
          <p className="mt-6 max-w-lg text-lg leading-relaxed text-muted">
            A small scanner for RSA, ECDSA, ECDH, Ed25519, and elliptic-curve code.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <a
              href="#demo"
              className="pressable inline-flex items-center gap-2 border border-canary bg-canary px-5 py-3 text-sm font-bold text-ink hover:bg-canary-bright"
            >
              Try the demo
              <span aria-hidden="true">↓</span>
            </a>
            <a
              href="https://github.com/web3wizzz/qanary"
              target="_blank"
              rel="noopener noreferrer"
              className="pressable inline-flex items-center gap-2 border border-line-strong bg-ink/70 px-5 py-3 text-sm font-bold text-bone hover:border-canary hover:text-canary"
            >
              GitHub
              <span aria-hidden="true">↗</span>
              <span className="sr-only">(opens in a new tab)</span>
            </a>
          </div>
        </div>

        <div className="min-w-0 lg:col-span-5">
          <div className="relative border border-line-strong bg-coal shadow-[8px_8px_0_rgba(248,226,49,0.14)]">
            <div className="flex items-center justify-between border-b border-line px-4 py-2.5 font-mono text-[11px] uppercase tracking-[0.16em]">
              <span className="flex items-center gap-2 text-muted">
                <span className="h-1.5 w-1.5 bg-canary" aria-hidden="true" />
                qanary
              </span>
              <button
                type="button"
                onClick={() => setRunId((value) => value + 1)}
                aria-label="Replay scan animation"
                className="pressable border border-line-strong px-2.5 py-1 text-[10px] uppercase tracking-[0.12em] text-bone hover:border-canary hover:text-canary"
              >
                Replay
              </button>
            </div>

            <div key={runId} aria-hidden="true">
              <div className="relative flex items-center justify-center overflow-hidden px-6 py-7">
                <div className="bg-grid-faint pointer-events-none absolute inset-0" />
                <CanaryMark
                  className="relative h-36 w-36 shadow-[10px_10px_0_rgba(248,226,49,0.12)] sm:h-40 sm:w-40"
                  react
                  reactDelay="1.2s"
                  blinkDelay="-1.6s"
                />
              </div>
              <div className="hazard-stripe h-2" />
              <div className="border-t border-line bg-ink/60 px-4 py-4 font-mono text-xs leading-6">
                <p className="flex items-center text-bone">
                  <span className="mr-1.5 text-canary">$</span>
                  <span className="hero-cmd">qanary scan ./src</span>
                  <span className="hero-cursor" />
                </p>
                <div className="mt-2 space-y-1">
                  {heroFindings.map((finding) => (
                    <p
                      key={finding.algorithm}
                      className="hero-finding break-words"
                      style={{ "--hero-delay": finding.delay } as CSSProperties}
                    >
                      <span className="text-bone">{finding.location}:</span>{" "}
                      <span className="bg-canary px-1 font-bold text-ink">[high]</span>{" "}
                      <span className="text-muted">{finding.algorithm}</span>
                    </p>
                  ))}
                </div>
                <p
                  className="hero-summary mt-2 text-dim"
                  style={{ "--hero-delay": "1.55s" } as CSSProperties}
                >
                  2 findings
                </p>
              </div>
            </div>

            <p className="sr-only">
              Example terminal output: qanary scan ./src finds RSA in main.go lines 10 and 16,
              and ECDSA (secp256k1) in Vault.sol line 42.
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}
