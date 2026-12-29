"use client";

import * as React from "react";

/** `true` on `lg` (>=1024px) and wider, where the traffic panel docks inline instead of a drawer. */
export function useDesktopSplit(): boolean {
  const [isDesktop, setIsDesktop] = React.useState(false);
  React.useEffect(() => {
    const mq = window.matchMedia("(min-width: 1024px)");
    const update = () => setIsDesktop(mq.matches);
    update();
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);
  return isDesktop;
}
