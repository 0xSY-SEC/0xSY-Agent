"use client";

import { ThemeProvider } from "next-themes";
import { AppShell } from "@/components/app-shell";
import { AppStoreProvider } from "@/components/app-store";
import { Toaster } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";

export function Providers({ children }: { children: React.ReactNode }) {
  return (
    <ThemeProvider attribute="class" defaultTheme="system" enableSystem disableTransitionOnChange>
      <TooltipProvider delayDuration={150}>
        <AppStoreProvider>
          <AppShell>{children}</AppShell>
          <Toaster position="top-center" />
        </AppStoreProvider>
      </TooltipProvider>
    </ThemeProvider>
  );
}
