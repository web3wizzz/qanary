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
                aria-label="Qanary on GitHub (opens in a new tab)"
                className="pressable-link inline-flex h-6 w-6 items-center justify-center"
              >
                <svg
                  viewBox="0 0 24 24"
                  className="h-4 w-4"
                  fill="currentColor"
                  aria-hidden="true"
                >
                  <path d="M12 .9a11.1 11.1 0 0 0-3.51 21.63c.56.1.76-.24.76-.54v-2.1c-3.1.68-3.76-1.32-3.76-1.32-.5-1.3-1.24-1.65-1.24-1.65-1.01-.7.08-.69.08-.69 1.12.08 1.7 1.15 1.7 1.15.99 1.69 2.6 1.2 3.23.92.1-.72.39-1.2.7-1.48-2.48-.28-5.09-1.24-5.09-5.52 0-1.22.43-2.22 1.15-3-.12-.28-.5-1.42.11-2.96 0 0 .94-.3 3.05 1.15a10.6 10.6 0 0 1 5.55 0c2.12-1.45 3.05-1.15 3.05-1.15.61 1.54.23 2.68.12 2.96.71.78 1.14 1.78 1.14 3.01 0 4.29-2.62 5.23-5.11 5.5.4.35.75 1.02.75 2.05v3.13c0 .3.2.65.77.54A11.1 11.1 0 0 0 12 .9Z" />
                </svg>
              </a>
            </li>
            <li>
              <a
                href="https://github.com/web3wizzz/qanary/blob/main/LICENSE"
                target="_blank"
                rel="noopener noreferrer"
                className="pressable-link inline-flex items-center gap-1.5 rounded-md border border-line bg-panel px-2 py-1 font-sans text-[10px] normal-case tracking-normal text-muted"
              >
                <svg
                  viewBox="0 0 20 20"
                  className="h-3.5 w-3.5 shrink-0"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  aria-hidden="true"
                >
                  <path d="M16.8 2.2C10.2 2.4 4.1 6.1 3.3 11.1c-.3 2 1.2 3.5 3.2 3.2 5-.8 8.7-6.9 8.9-13.5Z" />
                  <path d="M3.1 17.2c2.2-4.6 5.8-8.1 10.3-10.4M5.8 13.2l-2.4-.3m4.9-3.4L8 7.1m4.1-.1-.1-2.4" />
                </svg>
                <span>Apache-2.0 License</span>
                <span className="sr-only">(opens in a new tab)</span>
              </a>
            </li>
            <li>
              <a
                href="#top"
                aria-label="Back to top"
                className="pressable-link inline-flex h-6 w-6 items-center justify-center"
              >
                <svg
                  viewBox="0 0 16 16"
                  className="h-4 w-4"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.5"
                  aria-hidden="true"
                >
                  <path d="M8 13V3M4 7l4-4 4 4" />
                </svg>
              </a>
            </li>
          </ul>
        </nav>
      </div>
    </footer>
  );
}
