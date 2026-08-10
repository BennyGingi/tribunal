"use client";

import { useEffect } from "react";
import { ErrorState } from "@/lib/ui/error-state";

/**
 * Segment error boundary for the application shell. Catches render/data errors
 * in any app route and offers a retry. The raw error is logged to the console
 * for the developer but never surfaced to the user (it may carry internals).
 */
export default function AppError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error(error);
  }, [error]);

  return (
    <div className="py-12">
      <ErrorState
        message="This view failed to load. You can try again."
        action={
          <button
            type="button"
            onClick={reset}
            className="rounded border border-rule px-3 py-1.5 text-sm text-accent hover:bg-slab"
          >
            Try again
          </button>
        }
      />
    </div>
  );
}
