import { CanaryMark } from "./CanaryMark";

const navItems = [
  { href: "#risk", label: "Risk" },
  { href: "#demo", label: "Demo" },
  { href: "#cli", label: "CLI" },
  { href: "#limitations", label: "Limits" },
];

export function Header() {
  return (
    <header className="border-b border-line bg-ink">
      <div className="hazard-stripe h-1.5" aria-hidden="true" />
      <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-x-6 gap-y-3 px-5 py-4 sm:px-8">
        <a
          href="#top"
          className="flex items-center gap-3 font-mono text-sm font-bold uppercase tracking-[0.22em] text-bone"
        >
          <CanaryMark className="h-9 w-9" blinkDelay="-2.6s" />
          <span>Qanary</span>
        </a>
        <nav aria-label="Primary">
          <ul className="flex flex-wrap items-center gap-x-5 gap-y-2 font-mono text-xs uppercase tracking-[0.12em] text-muted">
            {navItems.map((item) => (
              <li key={item.href}>
                <a href={item.href} className="pressable-link">
                  {item.label}
                </a>
              </li>
            ))}
            <li>
              <a
                href="https://github.com/web3wizzz/qanary"
                target="_blank"
                rel="noopener noreferrer"
                aria-label="Qanary on GitHub (opens in a new tab)"
                className="pressable inline-flex items-center gap-1.5 border border-line-strong px-2.5 py-1.5 text-bone hover:border-canary hover:text-canary"
              >
                GitHub
                <span aria-hidden="true">↗</span>
              </a>
            </li>
          </ul>
        </nav>
      </div>
    </header>
  );
}
