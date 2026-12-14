// Reading the transparency logs directly, for `webcat audit --direct`: Rekor v2 shards through C2SP tlog-tiles and
// Sigsum logs through get-leaves, each verified against its signed head. The monitor (webcat-monitor) does the same
// walk server-side; this is the independent check on it, so layouts and names mirror its rekor_v2.py and sigsum.py.
import { createPublicKey, verify as verifySignature } from "node:crypto";
import { X509Certificate } from "@freedomofpress/sigstore-browser";
import { hashKey, importKey, verifySignedTreeHead } from "@freedomofpress/sigsum/dist/crypto.js";
import { parseCosignedTreeHead } from "@freedomofpress/sigsum/dist/proof.js";
import { RawPublicKey } from "@freedomofpress/sigsum/dist/types.js";
import { witnessTimestampsFromCosignedTreeHead } from "@freedomofpress/webcat/webcat/validators";
import { SAN_OID } from "./sigstore.js";
import { causeOf, external, failed, sha256 } from "./utils.js";

// ---------------------------------------------------------------------------
// Merkle trees (RFC 6962)

export const leafHash = (data: Uint8Array): Buffer => sha256(Buffer.concat([Buffer.from([0]), data]));
const nodeHash = (left: Uint8Array, right: Uint8Array): Buffer => sha256(Buffer.concat([Buffer.from([1]), left, right]));

// The streaming form of a root: the roots of the perfect subtrees covering [0, size), largest first. It is also
// all a resumed walk has to remember to keep checking the root as the log grows.
export class Frontier {
  constructor(
    public size = 0,
    public hashes: Buffer[] = [],
  ) {}

  append(hash: Buffer): void {
    let h = hash;
    for (let n = this.size; n & 1; n >>= 1) h = nodeHash(this.hashes.pop()!, h);
    this.hashes.push(h);
    this.size++;
  }

  root(): Buffer {
    return this.hashes.length ? this.hashes.reduceRight((right, left) => nodeHash(left, right)) : sha256("");
  }

  toJSON(): { size: number; hashes: string[] } {
    return { size: this.size, hashes: this.hashes.map((h) => h.toString("hex")) };
  }

  static from(state?: { size: number; hashes: string[] }): Frontier {
    return state ? new Frontier(state.size, state.hashes.map((h) => Buffer.from(h, "hex"))) : new Frontier();
  }
}

// Root over nodes of one height, where the last may be the root of a smaller tail: RFC 6962 pairs it the same way.
export function merkleRoot(hashes: Buffer[]): Buffer {
  const frontier = new Frontier();
  hashes.forEach((h) => frontier.append(h));
  return frontier.root();
}

// ---------------------------------------------------------------------------
// Signed notes and checkpoints (C2SP signed-note, tlog-checkpoint)

export interface Checkpoint {
  origin: string;
  size: number;
  root: Buffer;
}

// "— <name> <base64(4-byte key hint || signature)>" lines after the blank line that ends the body.
function splitNote(text: string): { body: string; signatures: Array<{ name: string; bytes: Buffer }> } {
  const at = text.indexOf("\n\n");
  if (at < 0) throw failed("checkpoint has no signature lines");
  const signatures = text
    .slice(at + 2)
    .split("\n")
    .filter((line) => line.startsWith("— "))
    .map((line) => {
      const [, name, b64] = line.split(" ");
      return { name, bytes: Buffer.from(b64, "base64") };
    });
  return { body: text.slice(0, at + 1), signatures };
}

// The log's own Ed25519 signature on its checkpoint. The key is the trusted root's SPKI DER; the note key hint is
// SHA-256(origin || "\n" || 0x01 || raw key)[:4], 0x01 being the Ed25519 signature type.
export function verifyCheckpoint(text: string, origin: string, spki: Buffer): Checkpoint {
  const { body, signatures } = splitNote(text);
  const [first, size, root] = body.split("\n");
  if (first !== origin) throw failed(`checkpoint is for ${first}, not ${origin}`);
  const hint = sha256(Buffer.concat([Buffer.from(`${origin}\n\x01`), spki.subarray(-32)])).subarray(0, 4);
  const own = signatures.find((s) => s.name === origin && s.bytes.subarray(0, 4).equals(hint));
  if (!own) throw failed(`checkpoint for ${origin} is not signed by the enrolled log key`);
  const key = createPublicKey({ key: spki, format: "der", type: "spki" });
  if (!verifySignature(null, Buffer.from(body), key, own.bytes.subarray(4))) throw failed(`checkpoint signature for ${origin} does not verify`);
  return { origin, size: Number(size), root: Buffer.from(root, "base64") };
}

// ---------------------------------------------------------------------------
// Rekor v2 (tlog-tiles)

export const WIDTH = 256;

// Tile index as a path: 1234067 -> x001/x234/067
export function tilePath(n: number): string {
  const digits = String(n);
  const padded = digits.padStart(Math.max(3, Math.ceil(digits.length / 3) * 3), "0");
  const parts = padded.match(/.{3}/g)!;
  return [...parts.slice(0, -1).map((p) => `x${p}`), parts[parts.length - 1]].join("/");
}

// An entry bundle is the entries back to back, each behind its big-endian 16-bit length.
export function splitBundle(bundle: Buffer): Buffer[] {
  const entries: Buffer[] = [];
  for (let at = 0; at < bundle.length; ) {
    const length = bundle.readUInt16BE(at);
    if (at + 2 + length > bundle.length) throw failed("entry bundle is truncated");
    entries.push(bundle.subarray(at + 2, at + 2 + length));
    at += 2 + length;
  }
  return entries;
}

// Tile servers shed load with 429 and 5xx; a long walk must ride those out.
async function fetchBytes(url: string): Promise<Buffer> {
  for (let attempt = 1; ; attempt++) {
    const response = await fetch(url).catch((err) => {
      throw external(`failed to fetch ${url}: ${causeOf(err)}`);
    });
    if (response.ok) return Buffer.from(await response.arrayBuffer());
    if (attempt === 3 || (response.status < 500 && response.status !== 429)) throw external(`failed to fetch ${url}: HTTP ${response.status}`);
    await new Promise((resolve) => setTimeout(resolve, 2000 * attempt));
  }
}

// A trusted root lists Rekor v1 and v2 logs alike; only the v2 ones answer the tile API.
export const servesTiles = async (url: string): Promise<boolean> => (await fetch(`${url}/checkpoint`).catch(() => null))?.ok === true;

const split32 = (data: Buffer): Buffer[] => Array.from({ length: data.length / 32 }, (_, i) => data.subarray(32 * i, 32 * i + 32));

// One shard. Hash tiles above level 0 are 8 KB and shared by everything beneath them, so they are kept for the run;
// level-0 tiles are read once, with their bundle.
export class RekorV2 {
  private readonly tiles = new Map<string, Buffer[]>();

  constructor(
    readonly url: string,
    readonly origin: string,
    private readonly key: Buffer,
  ) {}

  async checkpoint(): Promise<Checkpoint> {
    return verifyCheckpoint((await fetchBytes(`${this.url}/checkpoint`)).toString(), this.origin, this.key);
  }

  // Hashes of tile (level, n); width > 0 asks for the partial tile at the right edge of the level.
  private async tile(level: number, n: number, width = 0): Promise<Buffer[]> {
    const id = `${level}/${n}/${width}`;
    let hashes = this.tiles.get(id);
    if (!hashes) {
      const data = await fetchBytes(`${this.url}/tile/${level}/${tilePath(n)}${width ? `.p/${width}` : ""}`);
      if (data.length !== 32 * (width || WIDTH)) throw failed(`${this.origin}: hash tile ${level}/${n} has ${data.length / 32} hashes, want ${width || WIDTH}`);
      hashes = split32(data);
      if (level > 0) this.tiles.set(id, hashes);
    }
    return hashes;
  }

  // The root at `size` from the tiles alone: at every level the partial tile at the right edge plus the root of
  // what lies below it, up to the level whose tile 0 spans the whole tree.
  async root(size: number): Promise<Buffer> {
    let below: Buffer | undefined;
    for (let level = 0; ; level++) {
      const span = WIDTH ** level;
      const n = Math.floor(size / span / WIDTH);
      const width = Math.floor(size / span) % WIDTH;
      const hashes = width ? [...(await this.tile(level, n, width))] : [];
      if (below) hashes.push(below);
      if (hashes.length) below = merkleRoot(hashes);
      if (n === 0) return below ?? sha256("");
    }
  }

  // The entries of bundle n at log size `size`: each hashed against its tile, the tile against its parents up to the
  // partial tiles that root() ties to the checkpoint. A mismatch anywhere is a broken log, not a retry.
  async bundle(n: number, size: number): Promise<Buffer[]> {
    const width = n < Math.floor(size / WIDTH) ? 0 : size % WIDTH;
    const [data, hashes] = await Promise.all([
      fetchBytes(`${this.url}/tile/entries/${tilePath(n)}${width ? `.p/${width}` : ""}`),
      this.tile(0, n, width),
    ]);
    const entries = splitBundle(data);
    if (entries.length !== hashes.length) throw failed(`${this.origin}: bundle ${n} has ${entries.length} entries, its hash tile ${hashes.length}`);
    entries.forEach((entry, k) => {
      if (!leafHash(entry).equals(hashes[k])) throw failed(`${this.origin}: entry ${n * WIDTH + k} does not hash to its tile`);
    });
    let node = merkleRoot(hashes);
    for (let level = 0, i = n; i < Math.floor(size / WIDTH ** (level + 1)); level++) {
      const parent = Math.floor(i / WIDTH);
      const partial = parent === Math.floor(size / WIDTH ** (level + 2)) ? Math.floor(size / WIDTH ** (level + 1)) % WIDTH : 0;
      const parentHashes = await this.tile(level + 1, parent, partial);
      if (!node.equals(parentHashes[i % WIDTH])) throw failed(`${this.origin}: tile ${level}/${i} is not what tile ${level + 1}/${parent} records`);
      node = merkleRoot(parentHashes);
      i = parent;
    }
    return entries;
  }
}

export interface EntrySigner {
  kind: string;
  artifact: string; // hex sha256 of what was signed
  certificate?: X509Certificate;
  keyDigest?: string; // hex sha256 of a bare public key, when there is no certificate
}

// The signers of a v2 entry (protojson dev.sigstore.rekor.v2.Entry): one for a hashedrekord, one per DSSE signature.
export function entrySigners(entry: Buffer): EntrySigner[] {
  const parsed = JSON.parse(entry.toString());
  const spec = parsed.spec?.hashedRekordV002 ?? parsed.spec?.dsseV002;
  if (!spec) throw failed(`unknown Rekor v2 entry kind ${parsed.kind}`);
  const artifact = Buffer.from((spec.data ?? spec.payloadHash).digest, "base64").toString("hex");
  return (spec.signatures ?? [spec.signature]).map((s: any) =>
    s.verifier.x509Certificate
      ? { kind: parsed.kind, artifact, certificate: X509Certificate.parse(Buffer.from(s.verifier.x509Certificate.rawBytes, "base64")) }
      : { kind: parsed.kind, artifact, keyDigest: sha256(Buffer.from(s.verifier.publicKey?.rawBytes ?? "", "base64")).toString("hex") },
  );
}

// What the extension reads from a signer certificate (its ClaimPolicy in @freedomofpress/webcat validators): the
// SAN in any of its three forms, and Fulcio extensions as DER UTF8Strings (v2 OIDs) or raw text (v1).
export type ClaimsCertificate = Pick<X509Certificate, "extension" | "extSubjectAltName">;
const FULCIO_OTHERNAME_OID = "1.3.6.1.4.1.57264.1.7";

export function certificateSans(cert: ClaimsCertificate): string[] {
  const san = cert.extSubjectAltName;
  return san ? [san.uri, san.rfc822Name, san.otherName(FULCIO_OTHERNAME_OID)].filter((s): s is string => !!s) : [];
}

export function extensionText(cert: ClaimsCertificate, oid: string): string | undefined {
  const ext = cert.extension(oid);
  if (!ext) return undefined;
  const inner = ext.valueObj.subs[0]?.value;
  return new TextDecoder().decode(inner?.length ? inner : ext.value);
}

const claimMatches = (expected: string, got: string): boolean => (expected.startsWith("^") ? got.startsWith(expected.slice(1)) : got === expected);

// Every claim must hold; a leading "^" is a prefix; the SAN claim is satisfied by any SAN.
export function matchesClaims(cert: ClaimsCertificate, claims: Record<string, string>): boolean {
  return Object.entries(claims).every(([oid, expected]) => {
    if (oid === SAN_OID) return certificateSans(cert).some((san) => claimMatches(expected, san));
    const got = extensionText(cert, oid);
    return got !== undefined && claimMatches(expected, got);
  });
}

// ---------------------------------------------------------------------------
// Sigsum

export interface SigsumLeaf {
  index: number;
  checksum: Buffer;
  signature: Buffer;
  keyHash: Buffer;
}

export const sigsumLeafHash = (leaf: SigsumLeaf): Buffer => sha256(Buffer.concat([Buffer.from([0]), leaf.checksum, leaf.signature, leaf.keyHash]));

// get-tree-head, accepted the way the extension accepts a manifest timestamp (signed by a policy log, cosigned by
// the witness quorum), and then required to be signed by the one log key the enrollment lists for this URL.
export async function sigsumTreeHead(url: string, logKey: Buffer, compiledPolicy: Uint8Array): Promise<{ size: number; root: Buffer }> {
  const text = (await fetchBytes(`${url}/get-tree-head`)).toString().trim();
  await witnessTimestampsFromCosignedTreeHead(compiledPolicy, text).catch((err) => {
    throw failed(`${url}: tree head rejected: ${causeOf(err)}`);
  });
  const head = parseCosignedTreeHead(text.split("\n")).SignedTreeHead;
  const key = await importKey(new RawPublicKey(logKey));
  if (!(await verifySignedTreeHead(head, key, await hashKey(key)))) throw failed(`${url}: tree head is not signed by the enrolled log key`);
  return { size: head.TreeHead.Size, root: Buffer.from(head.TreeHead.RootHash.bytes) };
}

// Leaves [from, to), as many per request as the log hands out: "leaf=<checksum> <signature> <key hash>" lines.
export async function* sigsumLeaves(url: string, from: number, to: number, batch = 4096): AsyncGenerator<SigsumLeaf> {
  for (let i = from; i < to; ) {
    const lines = (await fetchBytes(`${url}/get-leaves/${i}/${Math.min(i + batch, to)}`)).toString().split("\n").filter((l) => l.startsWith("leaf="));
    if (lines.length === 0) throw external(`${url}: no leaves returned from ${i}`);
    for (const line of lines) {
      const [checksum, signature, keyHash] = line.slice(5).split(" ").map((hex) => Buffer.from(hex, "hex"));
      yield { index: i++, checksum, signature, keyHash };
    }
  }
}
