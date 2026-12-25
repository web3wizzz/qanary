import { Reveal } from "./Reveal";
import { SectionHeading } from "./SectionHeading";

const atRisk = ["RSA", "ECDSA", "ECDH", "Ed25519", "secp256k1", "BN254"];

const impacts = [
  {
    title: "Signatures can be forged",
    body: "Recovering a private key would let an attacker create signatures that appear legitimate.",
  },
  {
    title: "Saved traffic can be decrypted later",
    body: "Encrypted sessions captured today can be stored and decrypted once a sufficiently large quantum computer exists.",
  },
  {
    title: "AES and SHA-2 are not this scanner's focus",
    body: "Shor's algorithm does not target AES or SHA-2; Qanary focuses on public-key and elliptic-curve cryptography.",
  },
];

export function RiskSection() {
  return (
    <section id="risk" aria-labelledby="risk-title" className="border-b border-line py-16 sm:py-20">
      <div className="mx-auto max-w-6xl px-5 sm:px-8">
        <Reveal>
          <SectionHeading
            index="02"
            kicker="The risk"
            id="risk-title"
            title="Shor breaks public-key crypto."
          />
        </Reveal>

        <Reveal delay={70} className="mt-8">
          <div className="relative overflow-hidden border border-line bg-panel/70">
            <div
              className="bg-grid-faint pointer-events-none absolute inset-0 opacity-60"
              aria-hidden="true"
            />
            <div className="relative grid grid-cols-1 md:grid-cols-[1fr_auto_1fr]">
              <div className="min-w-0 p-5 sm:p-7">
                <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-dim">
                  Today
                </p>
                <p className="mt-3 max-w-md text-lg font-bold leading-snug tracking-[-0.01em] text-bone">
                  Public-key cryptography protects signatures and key exchange.
                </p>
                <ul className="mt-4 flex flex-wrap gap-1.5" aria-label="Algorithms at risk">
                  {atRisk.map((algorithm) => (
                    <li
                      key={algorithm}
                      className="border border-line-strong bg-coal px-2 py-1 font-mono text-xs text-bone"
                    >
                      {algorithm}
                    </li>
                  ))}
                </ul>
              </div>

              <div
                className="flex items-center justify-center border-y border-line px-4 py-3 md:border-x md:border-y-0 md:px-6"
                aria-hidden="true"
              >
                <span className="risk-arrow inline-block font-mono text-xs uppercase tracking-[0.16em] text-canary">
                  Shor <span className="inline-block md:ml-1">→</span>
                </span>
              </div>

              <div className="min-w-0 bg-canary/10 p-5 sm:p-7">
                <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-canary">
                  Quantum
                </p>
                <p className="mt-3 max-w-md text-lg font-bold leading-snug tracking-[-0.01em] text-bone">
                  On a sufficiently large quantum computer, Shor's algorithm breaks these
                  assumptions.
                </p>
                <p className="mt-3 max-w-md text-sm leading-relaxed text-muted">
                  Factoring and discrete logarithms become tractable, exposing keys and
                  signatures.
                </p>
              </div>
            </div>
          </div>
        </Reveal>

        <Reveal delay={120} className="mt-8">
          <ul className="grid grid-cols-1 gap-5 md:grid-cols-3">
            {impacts.map((impact, index) => (
              <li key={impact.title} className="min-w-0 border-t border-line pt-4">
                <span className="font-mono text-[11px] text-canary">
                  {String(index + 1).padStart(2, "0")}
                </span>
                <h3 className="mt-2 text-base font-bold leading-snug tracking-[-0.01em] text-bone">
                  {impact.title}
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-muted">{impact.body}</p>
              </li>
            ))}
          </ul>
        </Reveal>
      </div>
    </section>
  );
}
