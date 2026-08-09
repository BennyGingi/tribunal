import { describe, expect, it } from "vitest";
import {
  createSafeFetch,
  isBlockedIp,
  SafeFetchError,
  type DnsResolver,
  type ResolvedAddress,
  type SafeFetchReason,
  type Transport,
  type TransportRequest,
  type TransportResponse,
} from "./safe-fetch";

// --- helpers ----------------------------------------------------------------

function bodyFrom(chunks: Array<string | Uint8Array>): AsyncIterable<Uint8Array> {
  return {
    async *[Symbol.asyncIterator]() {
      for (const chunk of chunks) {
        yield typeof chunk === "string" ? new TextEncoder().encode(chunk) : chunk;
      }
    },
  };
}

function ok(text = "ok"): TransportResponse {
  return { status: 200, headers: { "content-type": "text/plain" }, body: bodyFrom([text]) };
}

function redirect(location: string, status = 302): TransportResponse {
  return { status, headers: { location }, body: bodyFrom([]) };
}

function recording(
  handler: (req: TransportRequest) => TransportResponse | Promise<TransportResponse>,
) {
  const calls: TransportRequest[] = [];
  const transport: Transport = async (req) => {
    calls.push(req);
    return handler(req);
  };
  return { transport, calls };
}

const neverResolve: DnsResolver = async () => {
  throw new Error("resolve should not have been called");
};

const neverTransport: Transport = async () => {
  throw new Error("transport should not have been called");
};

function staticResolve(map: Record<string, ResolvedAddress[]>): DnsResolver {
  return async (hostname) => {
    const found = map[hostname];
    if (!found) throw new Error(`no DNS record for ${hostname}`);
    return found;
  };
}

async function reasonOf(
  promise: Promise<unknown>,
): Promise<{ reason: SafeFetchReason; message: string }> {
  try {
    await promise;
    throw new Error("expected safeFetch to reject");
  } catch (error) {
    if (!(error instanceof SafeFetchError)) {
      throw new Error(`expected SafeFetchError, got ${String(error)}`);
    }
    return { reason: error.reason, message: error.message };
  }
}

const PUBLIC_A: ResolvedAddress = { address: "93.184.216.34", family: 4 };
const PUBLIC_B: ResolvedAddress = { address: "8.8.8.8", family: 4 };
const PRIVATE: ResolvedAddress = { address: "10.0.0.1", family: 4 };

// --- isBlockedIp table ------------------------------------------------------

describe("isBlockedIp", () => {
  const blocked = [
    "0.0.0.0",
    "0.255.255.255",
    "10.0.0.1",
    "10.255.255.255",
    "100.64.0.1",
    "100.127.255.255",
    "127.0.0.1",
    "127.255.255.255",
    "169.254.0.1",
    "169.254.169.254",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.0.1",
    "192.168.255.255",
    "224.0.0.1",
    "255.255.255.255",
    "::1",
    "::",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "::ffff:169.254.169.254",
    "::ffff:7f00:1", // compressed mapped 127.0.0.1
    "::127.0.0.1", // deprecated IPv4-compatible
  ];
  const allowed = [
    "8.8.8.8",
    "93.184.216.34",
    "1.1.1.1",
    "172.15.255.255", // just below 172.16/12
    "172.32.0.1", // just above 172.16/12
    "100.63.255.255", // just below CGNAT
    "100.128.0.1", // just above CGNAT
    "11.0.0.1",
    "2606:4700:4700::1111", // Cloudflare public IPv6
    "::ffff:8.8.8.8",
  ];

  it.each(blocked)("blocks %s", (ip) => {
    expect(isBlockedIp(ip)).toBe(true);
  });

  it.each(allowed)("allows %s", (ip) => {
    expect(isBlockedIp(ip)).toBe(false);
  });

  it("blocks anything that is not a valid IP", () => {
    expect(isBlockedIp("not-an-ip")).toBe(true);
    expect(isBlockedIp("")).toBe(true);
  });
});

// --- scheme abuse -----------------------------------------------------------

describe("scheme allowlist", () => {
  it.each([
    "file:///etc/passwd",
    "ftp://example.com/x",
    "gopher://example.com/",
    "data:text/plain,hi",
  ])("rejects %s before touching DNS or the network", async (url) => {
    const { transport, calls } = recording(() => ok());
    const safeFetch = createSafeFetch({ resolve: neverResolve, transport });
    const { reason } = await reasonOf(safeFetch(url));
    expect(reason).toBe("blocked_scheme");
    expect(calls).toHaveLength(0);
  });
});

// --- blocked IP literals in every notation ----------------------------------

describe("blocked IP literals", () => {
  const ipv4Literals = [
    "127.0.0.1",
    "10.0.0.1",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.1",
    "169.254.169.254",
    "100.64.0.1",
    "0.0.0.0",
    "0177.0.0.1", // octal -> 127.0.0.1
    "0x7f.0.0.1", // hex octet -> 127.0.0.1
    "2130706433", // decimal dword -> 127.0.0.1
    "0x7f000001", // hex dword -> 127.0.0.1
    "127.1", // shorthand -> 127.0.0.1
    "0xa000001", // hex dword -> 10.0.0.1
  ];
  const ipv6Literals = [
    "[::1]",
    "[fc00::1]",
    "[fd00::1]",
    "[fe80::1]",
    "[::ffff:127.0.0.1]",
    "[::ffff:10.0.0.1]",
    "[::ffff:169.254.169.254]",
  ];

  it.each([...ipv4Literals, ...ipv6Literals])("rejects %s without connecting", async (host) => {
    const { transport, calls } = recording(() => ok());
    const safeFetch = createSafeFetch({ resolve: neverResolve, transport });
    const { reason } = await reasonOf(safeFetch(`http://${host}/path`));
    expect(reason).toBe("blocked_address");
    expect(calls).toHaveLength(0);
  });

  it("allows a public IP literal and pins it", async () => {
    const { transport, calls } = recording(() => ok("hello"));
    const safeFetch = createSafeFetch({ resolve: neverResolve, transport });
    const res = await safeFetch("http://93.184.216.34/");
    expect(res.status).toBe(200);
    expect(calls[0]?.pinnedIp).toBe("93.184.216.34");
  });
});

// --- DNS resolution paths ---------------------------------------------------

describe("DNS resolution", () => {
  it("rejects when the host resolves to a private address", async () => {
    const { transport, calls } = recording(() => ok());
    const safeFetch = createSafeFetch({
      resolve: staticResolve({ "internal.test": [PRIVATE] }),
      transport,
    });
    const { reason } = await reasonOf(safeFetch("http://internal.test/"));
    expect(reason).toBe("blocked_address");
    expect(calls).toHaveLength(0);
  });

  it("rejects a mixed public/private DNS result", async () => {
    const { transport, calls } = recording(() => ok());
    const safeFetch = createSafeFetch({
      resolve: staticResolve({ "mixed.test": [PUBLIC_A, PRIVATE] }),
      transport,
    });
    const { reason } = await reasonOf(safeFetch("http://mixed.test/"));
    expect(reason).toBe("blocked_address");
    expect(calls).toHaveLength(0);
  });

  it("connects to a public host and pins the validated IP", async () => {
    const { transport, calls } = recording(() => ok("body"));
    const safeFetch = createSafeFetch({
      resolve: staticResolve({ "good.test": [PUBLIC_B] }),
      transport,
    });
    const res = await safeFetch("http://good.test/");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("body");
    expect(calls[0]?.pinnedIp).toBe("8.8.8.8");
  });

  it("surfaces a DNS failure as dns_error", async () => {
    const safeFetch = createSafeFetch({
      resolve: async () => {
        throw new Error("SERVFAIL");
      },
      transport: neverTransport,
    });
    const { reason } = await reasonOf(safeFetch("http://broken.test/"));
    expect(reason).toBe("dns_error");
  });

  it("treats an empty DNS result as dns_error", async () => {
    const safeFetch = createSafeFetch({
      resolve: async () => [],
      transport: neverTransport,
    });
    const { reason } = await reasonOf(safeFetch("http://empty.test/"));
    expect(reason).toBe("dns_error");
  });
});

// --- redirects --------------------------------------------------------------

describe("redirects", () => {
  it("re-validates each hop and blocks a redirect to an internal host", async () => {
    const { transport, calls } = recording((req) => {
      if (req.url.includes("start.test")) return redirect("http://evil.internal/");
      return ok();
    });
    const safeFetch = createSafeFetch({
      resolve: staticResolve({ "start.test": [PUBLIC_A], "evil.internal": [PRIVATE] }),
      transport,
    });
    const { reason } = await reasonOf(safeFetch("http://start.test/"));
    expect(reason).toBe("blocked_address");
    // Only the first hop connected; the internal redirect target was rejected
    // before any second connection.
    expect(calls).toHaveLength(1);
  });

  it("follows a valid redirect to a public host", async () => {
    const { transport, calls } = recording((req) => {
      if (req.url.includes("a.test")) return redirect("http://b.test/");
      return ok("final");
    });
    const safeFetch = createSafeFetch({
      resolve: staticResolve({ "a.test": [PUBLIC_A], "b.test": [PUBLIC_B] }),
      transport,
    });
    const res = await safeFetch("http://a.test/");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("final");
    expect(calls).toHaveLength(2);
  });

  it("stops a redirect loop at the cap", async () => {
    const { transport, calls } = recording((req) =>
      req.url.includes("a.test") ? redirect("http://b.test/") : redirect("http://a.test/"),
    );
    const safeFetch = createSafeFetch({
      resolve: staticResolve({ "a.test": [PUBLIC_A], "b.test": [PUBLIC_B] }),
      transport,
    });
    const { reason } = await reasonOf(safeFetch("http://a.test/"));
    expect(reason).toBe("too_many_redirects");
    // initial + 3 followed redirects = 4 connections, then the 4th redirect trips the cap.
    expect(calls).toHaveLength(4);
  });

  it("rejects a redirect without a Location header", async () => {
    const { transport } = recording(() => ({ status: 302, headers: {}, body: bodyFrom([]) }));
    const safeFetch = createSafeFetch({
      resolve: staticResolve({ "a.test": [PUBLIC_A] }),
      transport,
    });
    const { reason } = await reasonOf(safeFetch("http://a.test/"));
    expect(reason).toBe("redirect_without_location");
  });
});

// --- redirect header/body hygiene -------------------------------------------

function hasHeader(headers: Record<string, string>, name: string): boolean {
  return Object.keys(headers).some((key) => key.toLowerCase() === name.toLowerCase());
}

describe("redirect credential hygiene", () => {
  const SENSITIVE = {
    Authorization: "Bearer secret",
    Cookie: "session=abc",
    "X-Api-Key": "k1",
    "X-ApiKey": "k2",
    "X-Auth": "a1",
    "X-Custom-Token": "t1",
    "X-Keep": "keep-me",
  };

  it("strips sensitive headers on a cross-origin redirect", async () => {
    const { transport, calls } = recording((req) =>
      req.url.includes("a.test") ? redirect("http://b.test/") : ok("done"),
    );
    const safeFetch = createSafeFetch({
      resolve: staticResolve({ "a.test": [PUBLIC_A], "b.test": [PUBLIC_B] }),
      transport,
    });
    await safeFetch("http://a.test/", { headers: SENSITIVE });

    const second = calls[1]?.headers ?? {};
    for (const name of [
      "authorization",
      "cookie",
      "x-api-key",
      "x-apikey",
      "x-auth",
      "x-custom-token",
    ]) {
      expect(hasHeader(second, name)).toBe(false);
    }
    // Non-sensitive headers survive the hop.
    expect(hasHeader(second, "x-keep")).toBe(true);
    expect(hasHeader(second, "user-agent")).toBe(true);
  });

  it("keeps sensitive headers on a same-origin redirect", async () => {
    const { transport, calls } = recording((req) =>
      req.url.endsWith("/two") ? ok("done") : redirect("/two"),
    );
    const safeFetch = createSafeFetch({
      resolve: staticResolve({ "a.test": [PUBLIC_A] }),
      transport,
    });
    await safeFetch("http://a.test/one", { headers: SENSITIVE });

    const second = calls[1]?.headers ?? {};
    expect(hasHeader(second, "authorization")).toBe(true);
    expect(hasHeader(second, "x-api-key")).toBe(true);
  });

  it("drops the request body on a 303 that converts to GET", async () => {
    const { transport, calls } = recording((req) =>
      req.url.endsWith("/result") ? ok("done") : redirect("/result", 303),
    );
    const safeFetch = createSafeFetch({
      resolve: staticResolve({ "a.test": [PUBLIC_A] }),
      transport,
    });
    await safeFetch("http://a.test/submit", { method: "POST", body: "payload" });

    expect(calls[0]?.method).toBe("POST");
    expect(calls[1]?.method).toBe("GET");
    expect(calls[1]?.body).toBeUndefined();
  });
});

// --- size cap, timeout, error hygiene ---------------------------------------

describe("resource limits", () => {
  it("aborts an oversized response while streaming", async () => {
    const secret = "SENSITIVE_BODY_PAYLOAD_THAT_MUST_NOT_LEAK";
    const { transport } = recording(() => ({
      status: 200,
      headers: {},
      body: bodyFrom(["0123456789", secret]),
    }));
    const safeFetch = createSafeFetch({
      resolve: staticResolve({ "big.test": [PUBLIC_A] }),
      transport,
    });
    const { reason, message } = await reasonOf(safeFetch("http://big.test/", { maxBytes: 10 }));
    expect(reason).toBe("response_too_large");
    expect(message).not.toContain(secret);
  });

  it("times out a hanging request", async () => {
    const hanging: Transport = (req) =>
      new Promise((_resolve, reject) => {
        req.signal.addEventListener(
          "abort",
          () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })),
          { once: true },
        );
      });
    const safeFetch = createSafeFetch({
      resolve: staticResolve({ "slow.test": [PUBLIC_A] }),
      transport: hanging,
    });
    const { reason } = await reasonOf(safeFetch("http://slow.test/", { timeoutMs: 20 }));
    expect(reason).toBe("timeout");
  });

  it("reports a caller abort as aborted, not timeout", async () => {
    const abortAware: Transport = (req) =>
      new Promise((_resolve, reject) => {
        const fail = () => reject(Object.assign(new Error("aborted"), { name: "AbortError" }));
        if (req.signal.aborted) fail();
        else req.signal.addEventListener("abort", fail, { once: true });
      });
    const safeFetch = createSafeFetch({
      resolve: staticResolve({ "x.test": [PUBLIC_A] }),
      transport: abortAware,
    });
    const { reason } = await reasonOf(safeFetch("http://x.test/", { signal: AbortSignal.abort() }));
    expect(reason).toBe("aborted");
  });

  it("never leaks an upstream error payload into the thrown error", async () => {
    const leak = "UPSTREAM_INTERNAL_STACK_TRACE_SECRET";
    const throwing: Transport = async () => {
      throw new Error(leak);
    };
    const safeFetch = createSafeFetch({
      resolve: staticResolve({ "err.test": [PUBLIC_A] }),
      transport: throwing,
    });
    const { reason, message } = await reasonOf(safeFetch("http://err.test/"));
    expect(reason).toBe("request_failed");
    expect(message).not.toContain(leak);
  });
});

// --- malformed input --------------------------------------------------------

describe("malformed input", () => {
  it.each(["", "http://", "notaurl", "://missing-scheme"])(
    "rejects malformed URL %s",
    async (url) => {
      const safeFetch = createSafeFetch({ resolve: neverResolve, transport: neverTransport });
      const { reason } = await reasonOf(safeFetch(url));
      // "http://" has an empty host; the rest fail URL parsing.
      expect(["invalid_url", "blocked_scheme"]).toContain(reason);
    },
  );
});
