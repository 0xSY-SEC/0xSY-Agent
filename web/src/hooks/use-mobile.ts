import * as React from "react";

/**
 * Below this width the sidebar becomes an overlay drawer instead of a persistent 256px rail.
 * 768–1023 (tablets / small laptops) previously left only ~488px of content next to the sidebar,
 * which clipped project cards and toolbars; using the `lg` breakpoint keeps the desktop sidebar
 * intact at 1024px+ while giving tablets the full content width.
 */
const MOBILE_BREAKPOINT = 1024;

export function useIsMobile() {
  const [isMobile, setIsMobile] = React.useState<boolean | undefined>(undefined);

  React.useEffect(() => {
    const mql = window.matchMedia(`(max-width: ${MOBILE_BREAKPOINT - 1}px)`);
    const onChange = () => {
      setIsMobile(mql.matches);
    };
    mql.addEventListener("change", onChange);
    setIsMobile(mql.matches);
    return () => mql.removeEventListener("change", onChange);
  }, []);

  return !!isMobile;
}
