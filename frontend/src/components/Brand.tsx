export function Logo({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden>
      <path d="M32 3 7 12.5v18C7 46 17.5 57.5 32 61c14.5-3.5 25-15 25-30.5v-18z" fill="var(--brand)" />
      <path d="m21.5 32 7.5 7.5L44 24" fill="none" stroke="var(--on-brand)" strokeWidth="5.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function Wordmark() {
  return (
    <div className="flex items-center gap-2.5">
      <Logo />
      <span className="text-[17px] font-semibold tracking-tight">Aegis</span>
    </div>
  );
}
