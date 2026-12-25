import { useState } from "react";
import { Reveal } from "./Reveal";
import { SectionHeading } from "./SectionHeading";

const limitations = [
  {
    tag: "Scope",
    title: "Only .go and .sol files",
    body: "Other languages and file types are ignored. Files that cannot be parsed are reported, and scanning continues for the remaining files.",
  },
  {
    tag: "Go",
    title: "Syntactic, not whole-program",
    body: "Go files are parsed with go/parser and inspected with go/ast for imports and selector uses of the listed packages. Qanary does not track values through wrappers, interfaces, reflection, or build tags. Function-use classification is name-based.",
  },
  {
    tag: "Solidity",
    title: "Lightweight Solidity lexer",
    body: "Comments and string literals are ignored before tokenizing. Detection covers direct ecrecover and ECDSA.recover calls, BN254 precompile addresses 0x06, 0x07, and 0x08, inline-assembly call arguments, and address constant or immutable declarations. Precompile addresses in ordinary local variables or computed at runtime are not tracked, and wrapper libraries that hide calls behind other names are not detected.",
  },
  {
    tag: "Coverage",
    title: "Not exhaustive",
    body: "The listed packages and patterns are flagged because they implement RSA, finite-field or elliptic-curve cryptography. Qanary does not check every possible post-quantum concern, such as symmetric key sizes or protocol-level risks. A clean scan does not prove quantum resistance.",
  },
  {
    tag: "Severity",
    title: "Everything is reported as high",
    body: "All findings currently use the high severity label. Findings are grouped per algorithm and file for Go, with every import and use line listed; Solidity findings are reported per occurrence.",
  },
  {
    tag: "Migration",
    title: "No automatic fixes",
    body: "Qanary reports findings with a reason and a suggested next step. It does not rewrite code, verify interoperability, or carry out protocol migrations for you.",
  },
];

export function LimitationsSection() {
  const [openIndex, setOpenIndex] = useState<number | null>(null);

  return (
    <section
      id="limitations"
      aria-labelledby="limitations-title"
      className="border-b border-line py-16 sm:py-20"
    >
      <div className="mx-auto max-w-6xl px-5 sm:px-8">
        <Reveal>
          <SectionHeading
            index="04"
            kicker="Limits"
            id="limitations-title"
            title="What it doesn't do."
          />
        </Reveal>

        <Reveal delay={60} className="mt-8 border border-canary/40 bg-canary/10 px-5 py-4">
          <p className="font-mono text-xs font-bold uppercase tracking-[0.16em] text-canary sm:text-sm">
            A clean scan is not a clean bill of health.
          </p>
          <p className="mt-2 max-w-3xl text-sm leading-relaxed text-muted">
            Qanary checks only the listed patterns in .go and .sol files. A clean result does
            not prove quantum resistance.
          </p>
        </Reveal>

        <Reveal delay={100} className="mt-8 border-t border-line">
          <ul>
            {limitations.map((item, index) => {
              const isOpen = openIndex === index;
              const triggerId = `limitation-trigger-${index}`;
              const panelId = `limitation-panel-${index}`;
              return (
                <li key={item.tag} className="border-b border-line">
                  <button
                    type="button"
                    id={triggerId}
                    aria-expanded={isOpen}
                    aria-controls={panelId}
                    onClick={() => setOpenIndex(isOpen ? null : index)}
                    className="accordion-trigger pressable-row group flex w-full items-center gap-4 px-1 py-5 text-left sm:gap-6"
                  >
                    <span className="font-mono text-[11px] text-canary">
                      {String(index + 1).padStart(2, "0")}
                    </span>
                    <span className="min-w-0 flex-1 text-base font-bold tracking-[-0.01em] text-bone sm:text-lg">
                      {item.title}
                    </span>
                    <span className="hidden font-mono text-[10px] uppercase tracking-[0.16em] text-dim sm:inline">
                      {item.tag}
                    </span>
                    <svg
                      viewBox="0 0 16 16"
                      className="accordion-chevron h-4 w-4 shrink-0 text-canary"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="1.75"
                      aria-hidden="true"
                    >
                      <path d="M3 6l5 5 5-5" strokeLinecap="round" strokeLinejoin="round" />
                    </svg>
                  </button>
                  <div
                    id={panelId}
                    role="region"
                    aria-labelledby={triggerId}
                    aria-hidden={!isOpen}
                    className={`accordion-panel ${isOpen ? "is-open" : ""}`}
                  >
                    <div>
                      <p className="max-w-3xl pb-6 pl-7 pr-4 text-[15px] leading-relaxed text-muted sm:pl-10">
                        {item.body}
                      </p>
                    </div>
                  </div>
                </li>
              );
            })}
          </ul>
        </Reveal>
      </div>
    </section>
  );
}
