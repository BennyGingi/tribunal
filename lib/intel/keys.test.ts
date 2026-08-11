import { describe, expect, it } from "vitest";
import { createServerEnvKeyProvider, createSessionKeyProvider } from "./keys";

describe("createServerEnvKeyProvider", () => {
  it("resolves a mapped source's key from the injected env", async () => {
    const getKey = createServerEnvKeyProvider(
      { VIRUSTOTAL_API_KEY: "vt-key" },
      { virustotal: "VIRUSTOTAL_API_KEY" },
    );
    await expect(getKey("virustotal")).resolves.toBe("vt-key");
  });

  it("resolves undefined for a source with no mapping", async () => {
    const getKey = createServerEnvKeyProvider({ SOME: "x" }, {});
    await expect(getKey("virustotal")).resolves.toBeUndefined();
  });

  it("resolves undefined when the mapped var is absent from env", async () => {
    const getKey = createServerEnvKeyProvider({}, { virustotal: "VIRUSTOTAL_API_KEY" });
    await expect(getKey("virustotal")).resolves.toBeUndefined();
  });
});

describe("createSessionKeyProvider (Phase 2 stub)", () => {
  it("resolves nothing until BYOK lands", async () => {
    const getKey = createSessionKeyProvider();
    await expect(getKey("virustotal")).resolves.toBeUndefined();
  });
});
