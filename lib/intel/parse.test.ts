import { describe, expect, it } from "vitest";
import {
  defang,
  parseIndicator,
  parseIndicators,
  refang,
  type IndicatorType,
  type ParsedIndicator,
} from "./parse";

// Helper: parse and assert a clean type+value, failing loudly on null.
function parse(input: string): ParsedIndicator {
  const result = parseIndicator(input);
  if (result === null) throw new Error(`expected a parse for ${JSON.stringify(input)}`);
  return result;
}

describe("parseIndicator — type detection and canonicalization", () => {
  const cases: Array<[string, IndicatorType, string]> = [
    // IPv4
    ["8.8.8.8", "ip", "8.8.8.8"],
    ["1.1.1.1", "ip", "1.1.1.1"],
    ["203.0.113.7", "ip", "203.0.113.7"],
    // IPv6 — compressed
    ["2001:db8:0:0:0:0:0:1", "ip", "2001:db8::1"],
    ["2001:0db8:0000:0000:0000:0000:0000:0001", "ip", "2001:db8::1"],
    ["::1", "ip", "::1"],
    ["fe80::1", "ip", "fe80::1"],
    ["2001:DB8::AB", "ip", "2001:db8::ab"],
    // Domains — lowercased, trailing dot stripped
    ["example.com", "domain", "example.com"],
    ["Example.COM", "domain", "example.com"],
    ["sub.example.co.uk", "domain", "sub.example.co.uk"],
    ["example.com.", "domain", "example.com"],
    ["xn--nxasmq6b.example", "domain", "xn--nxasmq6b.example"],
    // IDNA / punycode normalization of unicode
    ["bücher.example", "domain", "xn--bcher-kva.example"],
    ["exämple.com", "domain", "xn--exmple-cua.com"],
    // URLs — scheme+host lowercased, path case preserved, fragment stripped, query kept
    ["https://Example.com/Path", "url", "https://example.com/Path"],
    ["http://example.com/a/B/c?Q=1#frag", "url", "http://example.com/a/B/c?Q=1"],
    ["HTTPS://EXAMPLE.COM", "url", "https://example.com/"],
    ["https://example.com/keep?a=1&b=2", "url", "https://example.com/keep?a=1&b=2"],
    // URL whose host is an IP literal
    ["http://192.168.1.1/admin", "url", "http://192.168.1.1/admin"],
    ["http://[2001:db8:0:0:0:0:0:1]/x", "url", "http://[2001:db8::1]/x"],
    // Scheme-less URL (has a path) vs the bare domain above
    ["example.com/login", "url", "http://example.com/login"],
    ["example.com/a.b.c/file.php", "url", "http://example.com/a.b.c/file.php"],
    // Hashes — lowercased, typed by length
    ["d41d8cd98f00b204e9800998ecf8427e", "hash", "d41d8cd98f00b204e9800998ecf8427e"],
    ["DA39A3EE5E6B4B0D3255BFEF95601890AFD80709", "hash", "da39a3ee5e6b4b0d3255bfef95601890afd80709"],
    [
      "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
      "hash",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ],
    // Emails — domain lowercased/IDNA, local case preserved
    ["User@Example.com", "email", "User@example.com"],
    ["alice.bob+tag@mail.example.co.uk", "email", "alice.bob+tag@mail.example.co.uk"],
    // CVE — uppercased
    ["cve-2021-44228", "cve", "CVE-2021-44228"],
    ["CVE-2014-0160", "cve", "CVE-2014-0160"],
    ["cve-2024-1234567", "cve", "CVE-2024-1234567"],
  ];

  it.each(cases)("%s → %s %s", (input, type, value) => {
    const result = parse(input);
    expect(result.type).toBe(type);
    expect(result.value).toBe(value);
  });

  it("tags hash kinds by digest length", () => {
    expect(parse("d41d8cd98f00b204e9800998ecf8427e").hashKind).toBe("md5");
    expect(parse("da39a3ee5e6b4b0d3255bfef95601890afd80709").hashKind).toBe("sha1");
    expect(
      parse("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855").hashKind,
    ).toBe("sha256");
  });
});

describe("parseIndicator — ambiguous cases", () => {
  it("distinguishes a bare domain from a scheme-less URL", () => {
    expect(parse("example.com").type).toBe("domain");
    expect(parse("example.com/").type).toBe("url");
    expect(parse("example.com/path").type).toBe("url");
  });

  it("keeps an IP-literal host as the URL host", () => {
    const r = parse("http://192.168.1.1:8080/x");
    expect(r.type).toBe("url");
    expect(r.value).toBe("http://192.168.1.1:8080/x");
  });

  it("treats an email whose domain looks like a URL correctly", () => {
    // A plain email with a multi-label domain is an email.
    expect(parse("newsletter@mail.example.com").type).toBe("email");
    // Once a path appears it is a URL with userinfo, not an email.
    const r = parse("user@example.com/inbox");
    expect(r.type).toBe("url");
    expect(r.value).toBe("http://user@example.com/inbox");
  });

  it("does not mistake a hash-length hex path segment for a hash", () => {
    const hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const withScheme = parse(`http://example.com/${hex}`);
    expect(withScheme.type).toBe("url");
    const schemeless = parse(`example.com/${hex}`);
    expect(schemeless.type).toBe("url");
    expect(schemeless.value).toBe(`http://example.com/${hex}`);
  });
});

describe("parseIndicator — defanged input is refanged before parsing", () => {
  const cases: Array<[string, IndicatorType, string]> = [
    ["8[.]8[.]8[.]8", "ip", "8.8.8.8"],
    ["example[.]com", "domain", "example.com"],
    ["example(.)com", "domain", "example.com"],
    ["example{.}com", "domain", "example.com"],
    ["example[dot]com", "domain", "example.com"],
    ["example(dot)com", "domain", "example.com"],
    ["hxxp://evil[.]com/path", "url", "http://evil.com/path"],
    ["hxxps://evil[.]com", "url", "https://evil.com/"],
    ["hXXp[://]evil[.]com/a", "url", "http://evil.com/a"],
    ["user[@]example[.]com", "email", "user@example.com"],
    ["user[at]example[dot]com", "email", "user@example.com"],
  ];

  it.each(cases)("%s → %s %s", (input, type, value) => {
    const result = parse(input);
    expect(result.type).toBe(type);
    expect(result.value).toBe(value);
  });

  it("refangs only the host's dots on a defanged URL whose path has dots", () => {
    // The path dots were never bracketed, so refang leaves them alone.
    const r = parse("hxxp://evil[.]com/a.b/c.php");
    expect(r.type).toBe("url");
    expect(r.value).toBe("http://evil.com/a.b/c.php");
  });
});

describe("parseIndicator — unwrapping", () => {
  it("strips symmetric wrappers", () => {
    expect(parse("<alice@example.com>").value).toBe("alice@example.com");
    expect(parse('"8.8.8.8"').value).toBe("8.8.8.8");
    expect(parse("(example.com)").type).toBe("domain");
  });
});

describe("parseIndicator — rejections (near-misses)", () => {
  const rejects = [
    "",
    "   ",
    "not an indicator",
    "hello",
    "999.1.1.1", // octet out of range
    "256.0.0.1", // octet out of range
    "01.2.3.4", // octal-ambiguous leading zero
    "1.2.3", // too few octets
    "1.2.3.4.5", // too many octets
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85", // 63 chars
    "d41d8cd98f00b204e9800998ecf8427", // 31 chars
    "g41d8cd98f00b204e9800998ecf8427e", // non-hex char
    "example", // single label, not a domain
    "localhost", // single label
    "http://localhost/x", // non-public single-label host
    "999.999.999.999", // not an IP, numeric TLD
    "ftp://example.com/file", // unsupported scheme
    "javascript:alert(1)", // unsupported scheme
    "cve-21-44228", // malformed CVE year
    "@example.com", // empty local part
    "user@", // empty domain
    "user@@example.com", // empty label domain
    "user name@example.com", // space in local part
  ];

  it.each(rejects)("rejects %j", (input) => {
    expect(parseIndicator(input)).toBeNull();
  });
});

describe("defang", () => {
  it("defangs IPs and domains — every dot", () => {
    expect(defang("8.8.8.8", "ip")).toBe("8[.]8[.]8[.]8");
    expect(defang("example.com", "domain")).toBe("example[.]com");
  });

  it("defangs URL scheme and host dots only, leaving the path literal", () => {
    expect(defang("http://evil.com/a.b/c.php", "url")).toBe("hxxp://evil[.]com/a.b/c.php");
    expect(defang("https://evil.com/x", "url")).toBe("hxxps://evil[.]com/x");
  });

  it("preserves URL port and query when defanging", () => {
    expect(defang("http://evil.com:8080/x?a=1", "url")).toBe("hxxp://evil[.]com:8080/x?a=1");
  });

  it("leaves an IP-literal URL host with no dots to bracket for IPv6", () => {
    expect(defang("http://[2001:db8::1]/x", "url")).toBe("hxxp://[2001:db8::1]/x");
    expect(defang("http://1.2.3.4/x", "url")).toBe("hxxp://1[.]2[.]3[.]4/x");
  });

  it("defangs emails — dots and the @", () => {
    expect(defang("user@example.com", "email")).toBe("user[@]example[.]com");
  });

  it("leaves hashes and CVEs untouched", () => {
    expect(defang("d41d8cd98f00b204e9800998ecf8427e", "hash")).toBe(
      "d41d8cd98f00b204e9800998ecf8427e",
    );
    expect(defang("CVE-2021-44228", "cve")).toBe("CVE-2021-44228");
  });
});

describe("refang", () => {
  const cases: Array<[string, string]> = [
    ["hxxp://x", "http://x"],
    ["hxxps://x", "https://x"],
    ["hXXp://x", "http://x"],
    ["evil[.]com", "evil.com"],
    ["evil(.)com", "evil.com"],
    ["evil{.}com", "evil.com"],
    ["evil[dot]com", "evil.com"],
    ["evil(dot)com", "evil.com"],
    ["evil{dot}com", "evil.com"],
    ["user[@]host", "user@host"],
    ["user(at)host", "user@host"],
    ["hxxp[://]evil[.]com", "http://evil.com"],
    ["a[.]b[.]c[.]d", "a.b.c.d"],
    // mixed and partial
    ["hxxps://a[.]b.c/d.e", "https://a.b.c/d.e"],
  ];

  it.each(cases)("%s → %s", (input, expected) => {
    expect(refang(input)).toBe(expected);
  });

  it("round-trips with defang for a URL with path dots", () => {
    const url = "http://evil.com/a.b/c.php";
    expect(refang(defang(url, "url"))).toBe(url);
  });
});

describe("parseIndicators — bulk", () => {
  it("splits on whitespace, commas, semicolons, and newlines", () => {
    const input = "8.8.8.8, example.com;1.1.1.1\n  cve-2021-44228\tevil[.]net";
    const { indicators } = parseIndicators(input);
    expect(indicators.map((i) => i.value)).toEqual([
      "8.8.8.8",
      "example.com",
      "1.1.1.1",
      "CVE-2021-44228",
      "evil.net",
    ]);
  });

  it("dedupes by canonical value across defanged and cased variants", () => {
    const input = "8.8.8.8 8[.]8[.]8[.]8 Example.com example.com EXAMPLE.com";
    const { indicators } = parseIndicators(input);
    expect(indicators.map((i) => i.value)).toEqual(["8.8.8.8", "example.com"]);
  });

  it("collects unrecognized tokens, deduped, and keeps them separate", () => {
    const input = "8.8.8.8 garbage 999.1.1.1 garbage nope";
    const { indicators, unrecognized } = parseIndicators(input);
    expect(indicators.map((i) => i.value)).toEqual(["8.8.8.8"]);
    expect(unrecognized).toEqual(["garbage", "999.1.1.1", "nope"]);
  });

  it("returns empty arrays for empty input", () => {
    expect(parseIndicators("")).toEqual({ indicators: [], unrecognized: [] });
    expect(parseIndicators("   \n \t ")).toEqual({ indicators: [], unrecognized: [] });
  });
});
