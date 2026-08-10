import type { ReactNode } from "react";

/**
 * Error state — a non-alarming failure panel. Takes a message and an optional
 * action (typically a retry button or a link back). Kept free of any secret or
 * upstream detail; callers pass a message safe to show a user.
 */
export interface ErrorStateProps {
  title?: string;
  message: string;
  action?: ReactNode;
}

export function ErrorState({ title = "Something went wrong", message, action }: ErrorStateProps) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 rounded-lg border border-rule bg-slab px-6 py-12 text-center">
      <h2 className="font-display text-lg text-text">{title}</h2>
      <p className="max-w-sm text-sm text-muted">{message}</p>
      {action ? <div className="mt-1">{action}</div> : null}
    </div>
  );
}
