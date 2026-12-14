// The direct log readers against a fake Rekor v2 shard and Sigsum log served from memory, checked against a plain
// recursive RFC 6962 implementation so the streaming and tile arithmetic cannot agree with itself by accident.
import { afterEach, describe, expect, it, vi } from "vitest";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { Frontier, RekorV2, WIDTH, leafHash, matchesClaims, merkleRoot, sigsumLeafHash, sigsumLeaves, splitBundle, tilePath, verifyCheckpoint } from "../src/logs.js";

const sha = (...parts: Uint8Array[]): Buffer => createHash("sha256").update(Buffer.concat(parts)).digest();
function mth(hashes: Buffer[]): Buffer {
  if (hashes.length === 0) return sha();
  if (hashes.length === 1) return hashes[0];
  let k = 1;
  while (k * 2 < hashes.length) k *= 2;
  return sha(Buffer.from([1]), mth(hashes.slice(0, k)), mth(hashes.slice(k)));
}

describe("merkle", () => {
  it("matches the recursive definition and resumes from its saved frontier", () => {
    for (const n of [0, 1, 2, 3, 7, 8, 9, 300]) {
      const hashes = Array.from({ length: n }, (_, i) => leafHash(Buffer.from(`leaf ${i}`)));
      expect(merkleRoot(hashes)).toEqual(mth(hashes));
      const half = new Frontier();
      hashes.slice(0, n >> 1).forEach((h) => half.append(h));
      const resumed = Frontier.from(JSON.parse(JSON.stringify(half)));
      hashes.slice(n >> 1).forEach((h) => resumed.append(h));
      expect(resumed.root()).toEqual(mth(hashes));
    }
  });
});

describe("tiles", () => {
  it("names tiles the tlog-tiles way and splits bundles", () => {
    expect(tilePath(0)).toBe("000");
    expect(tilePath(255)).toBe("255");
    expect(tilePath(256)).toBe("256");
    expect(tilePath(1000)).toBe("x001/000");
    expect(tilePath(1234067)).toBe("x001/x234/067");
    const entries = [Buffer.from("a"), Buffer.alloc(300, 1), Buffer.alloc(0)];
    const bundle = Buffer.concat(entries.flatMap((e) => [Buffer.from([e.length >> 8, e.length & 255]), e]));
    expect(splitBundle(bundle)).toEqual(entries);
    expect(() => splitBundle(bundle.subarray(0, 100))).toThrow("truncated");
  });
});

// A shard of 256*256 + 300 entries: a full level-1 tile, a partial one, and a partial level-2 tile above them.
const SIZE = WIDTH * WIDTH + 300;
const ORIGIN = "fake.rekor.test";
const entries = Array.from({ length: SIZE }, (_, i) => Buffer.from(`{"i":${i}}`));
const levels: Buffer[][] = [entries.map(leafHash)];
while (levels[levels.length - 1].length > 1) {
  const below = levels[levels.length - 1];
  const above: Buffer[] = [];
  for (let i = 0; i + WIDTH <= below.length; i += WIDTH) above.push(merkleRoot(below.slice(i, i + WIDTH)));
  if (above.length === 0) break;
  levels.push(above);
}
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const spki = publicKey.export({ type: "spki", format: "der" }) as Buffer;
function checkpoint(root: Buffer, origin = ORIGIN): string {
  const body = `${origin}\n${SIZE}\n${root.toString("base64")}\n`;
  const hint = sha(Buffer.from(`${origin}\n\x01`), spki.subarray(-32)).subarray(0, 4);
  return `${body}\n— ${origin} ${Buffer.concat([hint, sign(null, Buffer.from(body), privateKey)]).toString("base64")}\n`;
}
const tileIndex = (p: string): number => Number(p.replace(/x|\//g, ""));
let tamper: ((url: string, data: Buffer) => Buffer) | undefined;
function serve(url: string): Response {
  const p = url.replace("https://fake/api/v2", "");
  let data: Buffer | undefined;
  let m;
  if (p === "/checkpoint") data = Buffer.from(checkpoint(mth(levels[0])));
  else if ((m = /^\/tile\/entries\/(.+?)(?:\.p\/(\d+))?$/.exec(p))) {
    const n = tileIndex(m[1]);
    const slice = entries.slice(n * WIDTH, m[2] ? n * WIDTH + Number(m[2]) : (n + 1) * WIDTH);
    data = Buffer.concat(slice.flatMap((e) => [Buffer.from([e.length >> 8, e.length & 255]), e]));
  } else if ((m = /^\/tile\/(\d+)\/(.+?)(?:\.p\/(\d+))?$/.exec(p))) {
    const n = tileIndex(m[2]);
    data = Buffer.concat(levels[Number(m[1])].slice(n * WIDTH, m[3] ? n * WIDTH + Number(m[3]) : (n + 1) * WIDTH));
  }
  if (!data) return new Response("no", { status: 404 });
  return new Response(new Uint8Array(tamper ? tamper(p, data) : data));
}

describe("rekor v2", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    tamper = undefined;
  });

  it("verifies the checkpoint signature and origin", () => {
    const root = mth(levels[0]);
    expect(verifyCheckpoint(checkpoint(root), ORIGIN, spki)).toEqual({ origin: ORIGIN, size: SIZE, root });
    expect(() => verifyCheckpoint(checkpoint(root, "other.test"), ORIGIN, spki)).toThrow("not fake.rekor.test");
    expect(() => verifyCheckpoint(checkpoint(root).replace(`\n${SIZE}\n`, `\n${SIZE + 1}\n`), ORIGIN, spki)).toThrow("does not verify");
  });

  it("rebuilds the root from the tiles and ties every bundle to it", async () => {
    vi.stubGlobal("fetch", async (url: string) => serve(url));
    const rekor = new RekorV2("https://fake/api/v2", ORIGIN, spki);
    const head = await rekor.checkpoint();
    expect(await rekor.root(head.size)).toEqual(head.root);
    expect(await rekor.root(WIDTH * WIDTH)).toEqual(mth(levels[0].slice(0, WIDTH * WIDTH)));
    expect(await rekor.root(5)).toEqual(mth(levels[0].slice(0, 5)));
    for (const n of [0, 255, 256, 257]) {
      const got = await rekor.bundle(n, SIZE);
      expect(got).toEqual(entries.slice(n * WIDTH, (n + 1) * WIDTH));
    }
  });

  it("refuses a bundle whose entries or tiles do not hash up", async () => {
    vi.stubGlobal("fetch", async (url: string) => serve(url));
    const fresh = () => new RekorV2("https://fake/api/v2", ORIGIN, spki); // tiles above level 0 are memoized per instance
    tamper = (p, data) => (p === "/tile/entries/005" ? Buffer.concat([data.subarray(0, 2), Buffer.from("X"), data.subarray(3)]) : data);
    await expect(fresh().bundle(5, SIZE)).rejects.toThrow("entry 1280 does not hash to its tile");
    tamper = (p, data) => (p === "/tile/1/000" ? Buffer.concat([Buffer.alloc(32), data.subarray(32)]) : data);
    await expect(fresh().bundle(0, SIZE)).rejects.toThrow("tile 0/0 is not what tile 1/0 records");
    tamper = (p, data) => (p === "/tile/1/000" ? data.subarray(0, 32 * 255) : data);
    await expect(fresh().bundle(0, SIZE)).rejects.toThrow("hash tile 1/0 has 255 hashes");
  });
});

describe("claims", () => {
  const utf8 = (s: string) => new TextEncoder().encode(s);
  const cert = {
    extSubjectAltName: { uri: "https://github.com/o/r/.github/workflows/w.yml@refs/tags/v1", rfc822Name: undefined, otherName: () => undefined },
    extension: (oid: string) =>
      ({
        "1.3.6.1.4.1.57264.1.8": { value: utf8("DER"), valueObj: { subs: [{ value: utf8("https://token.actions.githubusercontent.com") }] } }, // v2: wrapped UTF8String
        "1.3.6.1.4.1.57264.1.2": { value: utf8("push"), valueObj: { subs: [] } }, // v1: raw
      })[oid],
  } as any;

  it("matches the way the extension does: all claims, prefixes, any SAN", () => {
    expect(matchesClaims(cert, { "1.3.6.1.4.1.57264.1.8": "https://token.actions.githubusercontent.com", "2.5.29.17": "^https://github.com/o/r/", "1.3.6.1.4.1.57264.1.2": "push" })).toBe(true);
    expect(matchesClaims(cert, { "2.5.29.17": "https://github.com/o/r/" })).toBe(false);
    expect(matchesClaims(cert, { "1.3.6.1.4.1.57264.1.2": "^pu", "1.3.6.1.4.1.57264.1.9": "anything" })).toBe(false);
  });
});

describe("sigsum", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("walks leaves in the log's batches and hashes them like the log", async () => {
    const leaves = Array.from({ length: 5 }, (_, i) => ({ index: i, checksum: sha(Buffer.from(`c${i}`)), signature: Buffer.alloc(64, i), keyHash: sha(Buffer.from("key")) }));
    const line = (l: (typeof leaves)[0]) => `leaf=${l.checksum.toString("hex")} ${l.signature.toString("hex")} ${l.keyHash.toString("hex")}`;
    vi.stubGlobal("fetch", async (url: string) => {
      const [, from, to] = /get-leaves\/(\d+)\/(\d+)$/.exec(url)!.map(Number);
      return new Response(leaves.slice(from, Math.min(to, from + 2)).map(line).join("\n") + "\n"); // the log caps batches at 2
    });
    const frontier = new Frontier();
    const got = [];
    for await (const leaf of sigsumLeaves("https://log.test", 0, 5, 4)) {
      got.push(leaf);
      frontier.append(sigsumLeafHash(leaf));
    }
    expect(got).toEqual(leaves);
    expect(frontier.root()).toEqual(mth(leaves.map((l) => sha(Buffer.from([0]), l.checksum, l.signature, l.keyHash))));
  });
});
