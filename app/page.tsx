import { redirect } from "next/navigation";

/**
 * The root path has no landing screen of its own yet; the workbench opens on the
 * dashboard. Anonymous visitors are allowed here — the dashboard is browsable on
 * the fixture tier.
 */
export default function Home() {
  redirect("/dashboard");
}
