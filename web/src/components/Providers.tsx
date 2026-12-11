"use client";

import { BootSequence } from "@/components/boot/BootSequence";
import { RouteProgress } from "@/components/boot/RouteProgress";
import { SmoothScrollProvider } from "@/components/scroll/SmoothScrollProvider";
import { ToastProvider } from "@/components/ui/LayoutPrimitives";
import { PreferencesProvider } from "@/lib/preferences";
import { EventStreamProvider } from "@/lib/sse/EventStreamProvider";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";

export function Providers({ children }: { children: ReactNode }) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            staleTime: 10_000,
            refetchOnWindowFocus: false,
            retry: false,
          },
        },
      })
  );

  return (
    <QueryClientProvider client={queryClient}>
      <PreferencesProvider>
        <SmoothScrollProvider>
          <ToastProvider>
            <EventStreamProvider>
              <RouteProgress />
              <BootSequence />
              {children}
            </EventStreamProvider>
          </ToastProvider>
        </SmoothScrollProvider>
      </PreferencesProvider>
    </QueryClientProvider>
  );
}
