"use client";

import NextLink from "next/link";
import { useRouter } from "next/navigation";
import * as React from "react";

/**
 * Client-side <Link> navigation relies on Next's RSC payload requests (`.txt` files) in the
 * static export. Flip this to false to fall back to plain full-page <a> navigation if the
 * static host cannot serve those payloads correctly.
 */
export const USE_CLIENT_LINK = true;

export interface AppLinkProps extends Omit<React.ComponentPropsWithoutRef<"a">, "href"> {
  href: string;
  prefetch?: boolean;
}

export const AppLink = React.forwardRef<HTMLAnchorElement, AppLinkProps>(function AppLink(
  { href, prefetch = false, ...props },
  ref,
) {
  if (!USE_CLIENT_LINK) {
    return <a ref={ref} href={href} {...props} />;
  }
  return <NextLink ref={ref} href={href} prefetch={prefetch} {...props} />;
});

/** Imperative navigation that follows the same Link / full-page strategy as AppLink. */
export function useAppNavigate(): (href: string) => void {
  const router = useRouter();
  return React.useCallback(
    (href: string) => {
      if (USE_CLIENT_LINK) router.push(href);
      else window.location.assign(href);
    },
    [router],
  );
}
