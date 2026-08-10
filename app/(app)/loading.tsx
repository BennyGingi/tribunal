/**
 * Segment loading state for the application shell. Rendered while a route's
 * server component streams. Intentionally quiet — a single muted line, no
 * spinner — matching an eight-hours-a-day analyst tool.
 */
export default function AppLoading() {
  return (
    <div className="animate-pulse py-12 text-sm text-muted" role="status" aria-live="polite">
      Loading…
    </div>
  );
}
