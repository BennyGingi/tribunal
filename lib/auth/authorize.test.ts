import { describe, expect, it } from "vitest";
import {
  authorizeRequest,
  can,
  isProtectedPath,
  type Action,
  type Viewer,
} from "@/lib/auth/authorize";

/**
 * The authorization helper is the intellectual core of the access model, so its
 * decision is tested for *every* (viewer, action) pair, not a sampled subset.
 */

const anonymous: Viewer = null;
const demo: Viewer = { role: "demo" };
const user: Viewer = { role: "user" };
const admin: Viewer = { role: "admin" };

const viewers: Array<[label: string, viewer: Viewer]> = [
  ["anonymous", anonymous],
  ["demo", demo],
  ["user", user],
  ["admin", admin],
];

const actions: Action[] = [
  "browse",
  "run_fixture_lookup",
  "create_live_job",
  "persist_byok_key",
];

// The complete decision table. `true` = allowed.
const expected: Record<string, Record<Action, boolean>> = {
  anonymous: {
    browse: true,
    run_fixture_lookup: true,
    create_live_job: false,
    persist_byok_key: false,
  },
  demo: {
    browse: true,
    run_fixture_lookup: true,
    create_live_job: false,
    persist_byok_key: false,
  },
  user: {
    browse: true,
    run_fixture_lookup: true,
    create_live_job: true,
    persist_byok_key: true,
  },
  admin: {
    browse: true,
    run_fixture_lookup: true,
    create_live_job: true,
    persist_byok_key: true,
  },
};

describe("can — every role/action pair", () => {
  for (const [label, viewer] of viewers) {
    for (const action of actions) {
      const want = expected[label]![action];
      it(`${label} · ${action} → ${want}`, () => {
        expect(can(viewer, action)).toBe(want);
      });
    }
  }
});

describe("live tier requires a real account", () => {
  it("open actions never depend on the viewer", () => {
    for (const [, viewer] of viewers) {
      expect(can(viewer, "browse")).toBe(true);
      expect(can(viewer, "run_fixture_lookup")).toBe(true);
    }
  });

  it("live actions are denied to anonymous and demo, allowed to user and admin", () => {
    expect(can(anonymous, "create_live_job")).toBe(false);
    expect(can(demo, "create_live_job")).toBe(false);
    expect(can(user, "create_live_job")).toBe(true);
    expect(can(admin, "persist_byok_key")).toBe(true);
  });
});

describe("route protection", () => {
  it("flags protected prefixes and their descendants", () => {
    expect(isProtectedPath("/settings")).toBe(true);
    expect(isProtectedPath("/settings/keys")).toBe(true);
    expect(isProtectedPath("/dashboard")).toBe(false);
    expect(isProtectedPath("/settingsx")).toBe(false); // prefix must be a segment
  });

  it("redirects an unauthenticated request to a protected route", () => {
    expect(
      authorizeRequest({ pathname: "/settings/keys", isAuthenticated: false }),
    ).toEqual({ type: "redirect" });
  });

  it("allows an authenticated request to a protected route", () => {
    expect(
      authorizeRequest({ pathname: "/settings/keys", isAuthenticated: true }),
    ).toEqual({ type: "allow" });
  });

  it("allows anyone through a public route", () => {
    expect(
      authorizeRequest({ pathname: "/dashboard", isAuthenticated: false }),
    ).toEqual({ type: "allow" });
  });
});
