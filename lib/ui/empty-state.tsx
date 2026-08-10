import type { ReactNode } from "react";

/**
 * Empty state — shown when a view has no data yet. Takes a message and an
 * optional action (a link or button the caller supplies). The title is set in
 * the display serif as a screen-level heading; the message is body sans.
 */
export interface EmptyStateProps {
  title?: string;
  message: string;
  action?: ReactNode;
}

export function EmptyState({ title = "Nothing here yet", message, action }: EmptyStateProps) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 rounded-lg border border-dashed border-rule bg-slab/40 px-6 py-12 text-center">
      <h2 className="font-display text-lg text-text">{title}</h2>
      <p className="max-w-sm text-sm text-muted">{message}</p>
      {action ? <div className="mt-1">{action}</div> : null}
    </div>
  );
}
