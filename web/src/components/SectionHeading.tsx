interface SectionHeadingProps {
  index: string;
  kicker: string;
  id: string;
  title: string;
}

export function SectionHeading({ index, kicker, id, title }: SectionHeadingProps) {
  return (
    <div className="max-w-3xl">
      <div className="flex items-center gap-3 font-mono text-xs uppercase tracking-[0.2em] text-canary">
        <span className="border border-canary/40 px-2 py-0.5">{index}</span>
        <span>{kicker}</span>
        <span className="h-px min-w-6 flex-1 bg-line-strong" aria-hidden="true" />
      </div>
      <h2
        id={id}
        className="mt-5 text-balance text-4xl font-black leading-[1.04] tracking-[-0.03em] text-bone sm:text-5xl"
      >
        {title}
      </h2>
    </div>
  );
}
