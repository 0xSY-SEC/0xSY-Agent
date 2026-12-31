/* eslint-disable @next/next/no-img-element */
import Image from "next/image";
import { cn } from "@/lib/utils";

/**
 * Shield-and-feather brand mark (transparent PNG in /public/logo.png).
 * The artwork loses its inner gaps below ~24px, so keep callers at size-icon-lg or larger.
 */
export function BrandMark({ className }: { className?: string }) {
  return (
    <Image
      src="/logo.png"
      alt=""
      width={256}
      height={256}
      priority
      aria-hidden="true"
      className={cn("size-icon-lg shrink-0 object-contain", className)}
    />
  );
}
