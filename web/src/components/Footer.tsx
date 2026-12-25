import { CanaryMark } from "./CanaryMark";

export function Footer() {
  return (
    <footer className="bg-ink">
      <div className="hazard-stripe h-1.5" aria-hidden="true" />
      <div className="mx-auto flex max-w-6xl flex-col gap-6 px-5 py-10 sm:px-8 md:flex-row md:items-center md:justify-between">
        <div className="flex items-start gap-3">
          <CanaryMark className="h-8 w-8 shrink-0" blinkDelay="-4.5s" />
          <div>
            <a
              href="#top"
              className="font-mono text-sm font-bold uppercase tracking-[0.22em] text-bone"
            >
              Qanary
            </a>
            <p className="mt-1 max-w-md text-xs leading-relaxed text-muted">
              Independent project. Not affiliated with or endorsed by any organization.
            </p>
          </div>
        </div>

        <nav aria-label="Footer">
          <ul className="flex flex-wrap items-center gap-5 font-mono text-[11px] uppercase tracking-[0.12em] text-muted">
            <li>
              <a
                href="https://github.com/web3wizzz/qanary"
                target="_blank"
                rel="noopener noreferrer"
                className="pressable-link"
              >
                GitHub <span aria-hidden="true">↗</span>
                <span className="sr-only">(opens in a new tab)</span>
              </a>
            </li>
            <li>
              <a
                href="https://github.com/web3wizzz/qanary/blob/main/LICENSE"
                target="_blank"
                rel="noopener noreferrer"
                className="pressable-link"
              >
                Apache-2.0 <span aria-hidden="true">↗</span>
                <span className="sr-only">(opens in a new tab)</span>
              </a>
            </li>
            <li>
              <a href="#top" className="pressable-link">
                Top <span aria-hidden="true">↑</span>
              </a>
            </li>
          </ul>
        </nav>
      </div>
    </footer>
  );
}
