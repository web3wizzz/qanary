import type { CSSProperties } from "react";

interface CanaryMarkProps {
  className?: string;
  blinkDelay?: string;
  react?: boolean;
  reactDelay?: string;
}

export function CanaryMark({
  className = "",
  blinkDelay = "0s",
  react = false,
  reactDelay = "0s",
}: CanaryMarkProps) {
  const style = {
    "--canary-blink-delay": blinkDelay,
    "--canary-react-delay": reactDelay,
  } as CSSProperties;

  return (
    <svg
      viewBox="0 0 64 64"
      className={`canary-mark ${react ? "is-reacting" : ""} ${className}`}
      style={style}
      aria-hidden="true"
      focusable="false"
    >
      <rect width="64" height="64" rx="12" fill="#f8e231" />
      <g className="canary-bird">
        <path d="M8 30l12 5-9 4-3 8 12-6Z" fill="#0a0b08" />
        <path
          d="M20 37c0-9 6.8-16 15.5-16 5.6 0 10.3 2.8 13 7h11l-9 6.2C48 40.5 41.7 45 34 45c-7.7 0-14-3.4-14-8Z"
          fill="#0a0b08"
        />
        <g className="canary-eye">
          <circle cx="42" cy="29" r="2.3" fill="#f8e231" />
          <circle cx="42.6" cy="29.4" r="1.05" fill="#0a0b08" />
        </g>
        <path
          d="M28 45v8M36 44l3 8"
          stroke="#0a0b08"
          strokeWidth="2.6"
          strokeLinecap="round"
        />
        <path
          d="M23 54h9M37 54h8"
          stroke="#0a0b08"
          strokeWidth="2.6"
          strokeLinecap="round"
        />
      </g>
    </svg>
  );
}
