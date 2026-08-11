import { EnrichInput } from "./enrich-input";

export const metadata = { title: "Dashboard" };

export default function DashboardPage() {
  return (
    <div className="flex flex-col gap-8">
      <header className="flex flex-col gap-2">
        <h1 className="font-display text-3xl font-semibold text-text">Dashboard</h1>
        <p className="max-w-prose text-muted">
          Paste an indicator to enrich it across every configured intel source.
        </p>
      </header>

      <section aria-label="Enrich an indicator" className="max-w-2xl">
        <EnrichInput />
      </section>
    </div>
  );
}
