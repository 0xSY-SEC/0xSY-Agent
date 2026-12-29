"use client";

import { ThemeProvider } from "next-themes";
import { AppShell } from "@/components/app-shell";
import { AppStoreProvider } from "@/components/app-store";
import { Toaster } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { WebTokenGate } from "./web-token-gate";

export function Providers({ children }: { children: React.ReactNode }) {
  return (
    <ThemeProvider attribute="class" defaultTheme="dark" enableSystem disableTransitionOnChange>
      <TooltipProvider delayDuration={150}>
        <AppStoreProvider>
          <AppShell>{children}</AppShell>
          <WebTokenGate />
          <Toaster position="top-center" />
        </AppStoreProvider>
      </TooltipProvider>
    </ThemeProvider>
  );
}
