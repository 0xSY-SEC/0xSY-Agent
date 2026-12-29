import { cn } from "@/lib/utils";

/** Minimal "0x" monogram used as the 0xSY Agent brand mark (inherits currentColor). */
export function BrandMark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={cn("size-icon", className)}
    >
      <rect x="3.25" y="6.75" width="8.5" height="10.5" rx="4.25" />
      <path d="M15 7.75 21 16.25" />
      <path d="M21 7.75 15 16.25" />
    </svg>
  );
}
