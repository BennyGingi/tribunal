"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

/**
 * Persistent left navigation. Client component only because it highlights the
 * active section via the current pathname; the labels are plain sans (never
 * serif — serif is reserved for titles and verdict words).
 */

const ITEMS = [
  { href: "/dashboard", label: "Dashboard" },
  { href: "/indicators", label: "Indicators" },
  { href: "/email", label: "Email Analysis" },
  { href: "/cases", label: "Cases" },
  { href: "/detections", label: "Detections" },
  { href: "/coverage", label: "Coverage" },
] as const;

export function Nav() {
  const pathname = usePathname();

  return (
    <nav aria-label="Primary" className="flex flex-col gap-0.5 p-3">
      {ITEMS.map((item) => {
        const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
        return (
          <Link
            key={item.href}
            href={item.href}
            aria-current={active ? "page" : undefined}
            className={
              "rounded px-3 py-2 text-sm transition-colors " +
              (active
                ? "bg-slab text-text"
                : "text-muted hover:bg-slab hover:text-text")
            }
          >
            {item.label}
          </Link>
        );
      })}
    </nav>
  );
}
