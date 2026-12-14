import { describe, expect, it } from "vitest";
import { formatAudit } from "../src/audit.js";

describe("audit", () => {
  it("formats a sigstore report with the extension's claim names and links", () => {
    const out = formatAudit({
      type: "sigstore",
      claims: { "1.3.6.1.4.1.57264.1.8": "https://token.actions.githubusercontent.com", "2.5.29.17": "^https://github.com/o/r/" },
      total: 1,
      truncated: false,
      entries: [{ log: "rekor-v1", log_index: 42, time: 0, kind: "hashedrekord", issuer: "i", identity: "https://github.com/o/r/.github/workflows/w.yml@refs/heads/main",
        ext: { "1.3.6.1.4.1.57264.1.20": "push", "1.3.6.1.4.1.57264.1.14": "refs/heads/main" }, search_url: "https://search.sigstore.dev/?logIndex=42" }],
    });
    expect(out).toContain("fulcio.8=https://token.actions.githubusercontent.com");
    expect(out).toContain("2.5.29.17=^https://github.com/o/r/");
    expect(out).toContain("1970-01-01 00:00  rekor-v1           42  hashedrekord push refs/heads/main");
    expect(out).toContain("https://search.sigstore.dev/?logIndex=42");
  });
  it("marks truncated sigsum histories", () => {
    const out = formatAudit({ type: "sigsum", signers: [{ signer: "k", key_hash: "h", total: 2, truncated: true, leaves: [{ log: "seasalp", index: 1, checksum: "c", leaf_url: null }] }] });
    expect(out).toContain("Leaves:  2+ (truncated, raise --limit)");
    expect(out).toContain("seasalp           1  c");
  });
});
