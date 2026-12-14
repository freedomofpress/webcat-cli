// webcat audit: everything the transparency logs hold for a site's signers.
// Scope is the enrollment the domain serves right now. Earlier enrollments are a TODO: walking them needs the chain's
// per-domain history endpoint, which does not exist yet.
// By default the webcat log auditor API answers: every Rekor entry (v1 and v2) whose certificate satisfies the
// enrollment claims with the extension's semantics (all must match, "^" is a prefix, the SAN claim matches any SAN),
// or every leaf in the enrolled Sigsum logs signed by each signer key.
// With --direct the CLI also reads the Rekor v2 shards and Sigsum logs itself, verifies them against their signed
// heads, and reports where the logs and the monitor disagree. Rekor v1 has no tile API and is monitor-only.
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import { type Enrollment, EnrollmentTypes, type SigstoreEnrollment, type SigsumEnrollment } from "./enrollment.js";
import { Frontier, RekorV2, WIDTH, certificateSans, entrySigners, extensionText, matchesClaims, servesTiles, sigsumLeafHash, sigsumLeaves, sigsumTreeHead } from "./logs.js";
import { ISSUER_V2_OID } from "./sigstore.js";
import { causeOf, external, failed, fetchJson, log, sha256 } from "./utils.js";

export const DEFAULT_AUDIT_API = "https://monitor-api.webcat.tech";
const PAGE = 2000; // the API's cap per answer

export interface SigstoreEntry { log: string; log_index: number; time: number; kind: string; issuer: string; identity: string; ext: Record<string, string>; search_url?: string; artifact?: string }
export interface SigsumLeafRecord { log: string; index: number; checksum: string; leaf_url: string | null }
export type AuditReport =
  | { type: "sigstore"; claims: Record<string, string>; total: number; truncated: boolean; entries: SigstoreEntry[] }
  | { type: "sigsum"; signers: Array<{ signer: string; key_hash: string; total: number; truncated: boolean; leaves: SigsumLeafRecord[] }> };

const b64url = (s: string): Buffer => Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64");
const signerKeyHash = (signer: string): string => sha256(b64url(signer)).toString("hex");

const get = async (api: string, path: string): Promise<any> => {
  const url = `${api.replace(/\/+$/, "")}${path}`;
  for (let attempt = 0; ; attempt++) {
    const r = await fetch(url).catch((err) => {
      throw external(`auditor API ${api}: ${causeOf(err)}`);
    });
    if (r.status === 503 && attempt === 0) {  // the API queues bursts briefly and then asks for a retry
      await new Promise((f) => setTimeout(f, 1000 * Number(r.headers.get("retry-after") ?? 2)));
      continue;
    }
    const body: any = await r.json().catch(() => ({}));
    if (!r.ok) {
      throw external(`auditor API ${api}: ${body.error ?? `HTTP ${r.status}`}`);
    }
    return body;
  }
};

// Follows the answer's cursor until `limit` rows are in hand or the history ends.
async function history(api: string, path: string, rows: string, limit: number): Promise<any> {
  let page = await get(api, `${path}&limit=${Math.min(limit, PAGE)}`);
  const all = [...page[rows]];
  while (page.cursor && all.length < limit) {
    page = await get(api, `${path}&limit=${Math.min(limit - all.length, PAGE)}&cursor=${encodeURIComponent(page.cursor)}`);
    all.push(...page[rows]);
  }
  return { ...page, [rows]: all, truncated: Boolean(page.cursor) };
}

export async function audit(api: string, enrollment: Enrollment, limit: number): Promise<AuditReport> {
  if (enrollment.type === EnrollmentTypes.Sigstore) {
    // claims[<oid>]=<value> query parameters (OpenAPI deepObject): readable, cacheable, and a shareable link.
    const qs = new URLSearchParams(Object.entries(enrollment.claims).map(([oid, v]) => [`claims[${oid}]`, v]));
    const r = await history(api, `/v1/sigstore/history?${qs}`, "entries", limit);
    return { type: "sigstore", claims: r.claims, total: r.total, truncated: r.truncated, entries: r.entries };
  }
  const signers = await Promise.all(
    enrollment.signers.map(async (signer) => {
      const key_hash = signerKeyHash(signer);
      const r = await history(api, `/v1/sigsum/history?key=${key_hash}`, "leaves", limit);
      return { signer, key_hash, total: r.total, truncated: r.truncated, leaves: r.leaves };
    }),
  );
  return { type: "sigsum", signers };
}

const when = (t: number): string => new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ");
const FULCIO = "1.3.6.1.4.1.57264.1.";
const claimName = (oid: string): string => (oid.startsWith(FULCIO) ? "fulcio." + oid.slice(FULCIO.length) : oid);

export function formatAudit(report: AuditReport): string {
  const out: string[] = [];
  if (report.type === "sigstore") {
    out.push(`Claims:  ${Object.entries(report.claims).map(([o, v]) => `${claimName(o)}=${v}`).join("  ")}`);
    out.push(`Entries: ${report.total}${report.truncated ? "+ (truncated, raise --limit)" : ""} matching these claims across Rekor v1 and v2`);
    for (const e of report.entries) {
      const trigger = e.ext[FULCIO + "20"] ?? e.ext[FULCIO + "2"] ?? "";
      const ref = e.ext[FULCIO + "14"] ?? e.ext[FULCIO + "6"] ?? "";
      out.push(`  ${when(e.time)}  ${e.log.padEnd(10)} ${String(e.log_index).padStart(10)}  ${e.kind.padEnd(12)} ${[trigger, ref].filter(Boolean).join(" ")}`);
      out.push(`    ${e.identity}${e.search_url ? `\n    ${e.search_url}` : ""}`);
    }
  } else {
    for (const s of report.signers) {
      out.push(`Signer:  ${s.signer}  (key hash ${s.key_hash})`);
      out.push(`Leaves:  ${s.total}${s.truncated ? "+ (truncated, raise --limit)" : ""} signed by this key in the indexed Sigsum logs`);
      for (const l of s.leaves) out.push(`  ${l.log.padEnd(10)} ${String(l.index).padStart(8)}  ${l.checksum}${l.leaf_url ? `  ${l.leaf_url}` : ""}`);
    }
  }
  return out.join("\n") + "\n";
}

// ---------------------------------------------------------------------------
// --direct: the logs themselves

// What a walk keeps between runs: how far it got, the Merkle frontier (Sigsum; Rekor v2 reads its roots from the
// tiles), and every entry that matched. The file belongs to one enrollment; a new enrollment starts a new walk.
export interface DirectState {
  enrollment: string;
  rekor: Record<string, { walked: number; entries: Record<string, SigstoreEntry> }>;
  sigsum: Record<string, { frontier: { size: number; hashes: string[] }; leaves: Record<string, string> }>;
}

export async function loadDirectState(file: string, enrollmentHash: string): Promise<DirectState> {
  const state: DirectState | null = await readFile(file, "utf8").then(JSON.parse).catch(() => null);
  if (state?.enrollment === enrollmentHash) return state;
  if (state) log(`${file}: walked for enrollment ${state.enrollment.slice(0, 16)}…, starting over for ${enrollmentHash.slice(0, 16)}…`);
  return { enrollment: enrollmentHash, rekor: {}, sigsum: {} };
}

async function saveDirectState(file: string, state: DirectState): Promise<void> {
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(`${file}.tmp`, JSON.stringify(state));
  await rename(`${file}.tmp`, file);
}

export interface DirectLogReport {
  log: string;           // the monitor's name for it, or the URL when the monitor does not index it
  url: string;
  size: number;          // the signed head
  walked: number;        // entries read and verified so far
  matches: number;
  agree: number;         // monitor rows the walk also found
  onlyInLog: string[];   // "index  identity" lines
  onlyInMonitor: string[];
  beyondWalk: number;    // monitor rows past what has been walked, undecidable yet
}

interface TrustedLog { baseUrl: string; publicKey: { rawBytes: string } }

export interface DirectReport {
  logs: DirectLogReport[];
  monitorOnly: string[]; // logs in the enrollment with no tile API (Rekor v1)
}

export interface DirectOptions {
  stateFile: string;
  maxBundles?: number;     // stop the Rekor v2 walk after this many new bundles this run
  monitor: AuditReport;    // what the monitor said, to compare against
  monitorLogs: Record<string, string>;  // host or URL -> the monitor's log name
}

const hostOf = (url: string): string => new URL(url).hostname;

// The monitor's names for the logs it indexes, keyed by host (Rekor) and URL (Sigsum).
export async function monitorLogNames(api: string): Promise<Record<string, string>> {
  const status = await get(api, "/v1/status");
  const names: Record<string, string> = {};
  for (const r of status.rekor ?? []) if (r.url) names[hostOf(r.url)] = r.log;
  for (const s of status.sigsum ?? []) if (s.url) names[s.url.replace(/\/+$/, "")] = s.log;
  return names;
}

function compare(found: Map<number, string>, walked: number, monitor: Array<{ index: number; label: string }>): Pick<DirectLogReport, "agree" | "onlyInLog" | "onlyInMonitor" | "beyondWalk"> {
  const seen = new Set<number>();
  const report = { agree: 0, onlyInLog: [] as string[], onlyInMonitor: [] as string[], beyondWalk: 0 };
  for (const m of monitor) {
    seen.add(m.index);
    if (m.index >= walked) report.beyondWalk++;
    else if (found.has(m.index)) report.agree++;
    else report.onlyInMonitor.push(`${String(m.index).padStart(10)}  ${m.label}`);
  }
  for (const [index, label] of found) if (!seen.has(index)) report.onlyInLog.push(`${String(index).padStart(10)}  ${label}`);
  return report;
}

async function walkRekorV2(enrollment: SigstoreEnrollment, state: DirectState, options: DirectOptions): Promise<DirectReport> {
  const report: DirectReport = { logs: [], monitorOnly: [] };
  let budget = options.maxBundles ?? Infinity;
  for (const tlog of (enrollment.trusted_root as { tlogs: TrustedLog[] }).tlogs) {
    const origin = hostOf(tlog.baseUrl);
    const rekor = new RekorV2(`${tlog.baseUrl.replace(/\/+$/, "")}/api/v2`, origin, Buffer.from(tlog.publicKey.rawBytes, "base64"));
    if (!(await servesTiles(rekor.url))) {
      report.monitorOnly.push(options.monitorLogs[origin] ?? origin);
      continue;
    }
    const own = (state.rekor[origin] ??= { walked: 0, entries: {} });
    const head = await rekor.checkpoint();
    if (!(await rekor.root(head.size)).equals(head.root)) throw failed(`${origin}: the tiles do not hash to the signed checkpoint root at size ${head.size}`);
    log(`${origin}: checkpoint at ${head.size} entries verified; walked ${own.walked}`);

    const full = Math.floor(head.size / WIDTH);
    const keep = (index: number, entry: Buffer) => {
      for (const signer of entrySigners(entry)) {
        if (!signer.certificate || !matchesClaims(signer.certificate, enrollment.claims)) continue;
        const ext: Record<string, string> = {};
        for (const e of signer.certificate.extensions) {
          const oid = e.subs[0].toOID();
          if (oid.startsWith(FULCIO) && oid !== ISSUER_V2_OID) ext[oid] = extensionText(signer.certificate, oid) ?? "";
        }
        own.entries[index] = {
          log: origin, log_index: index, kind: signer.kind, time: Math.floor(signer.certificate.notBefore.getTime() / 1000),
          issuer: extensionText(signer.certificate, ISSUER_V2_OID) ?? extensionText(signer.certificate, FULCIO + "1") ?? "",
          identity: certificateSans(signer.certificate)[0] ?? signer.artifact, ext, artifact: signer.artifact,
        };
      }
    };
    const CHUNK = 8;
    for (let n = Math.floor(own.walked / WIDTH); n < full && budget > 0; ) {
      const end = Math.min(n + CHUNK, full, n + budget);
      const bundles = await Promise.all(Array.from({ length: end - n }, (_, i) => rekor.bundle(n + i, head.size)));
      bundles.forEach((entries, i) => entries.forEach((entry, k) => keep((n + i) * WIDTH + k, entry)));
      budget -= end - n;
      own.walked = end * WIDTH;
      await saveDirectState(options.stateFile, state);
      if (end % (CHUNK * 50) === 0 || end === full) log(`${origin}: ${end}/${full} bundles (${Object.keys(own.entries).length} matches)`);
      n = end;
    }
    let walked = own.walked;
    if (walked === full * WIDTH && head.size % WIDTH) {  // the open bundle: read now, read again when it is full
      (await rekor.bundle(full, head.size)).forEach((entry, k) => keep(full * WIDTH + k, entry));
      walked = head.size;
      await saveDirectState(options.stateFile, state);
    }

    const name = options.monitorLogs[origin] ?? origin;
    const monitor = options.monitor.type === "sigstore" ? options.monitor.entries.filter((e) => e.log === name).map((e) => ({ index: e.log_index, label: e.identity })) : [];
    const found = new Map(Object.values(own.entries).map((e) => [e.log_index, e.identity]));
    report.logs.push({ log: name, url: rekor.url, size: head.size, walked, matches: found.size, ...compare(found, walked, monitor) });
  }
  return report;
}

async function walkSigsum(enrollment: SigsumEnrollment, state: DirectState, options: DirectOptions): Promise<DirectReport> {
  const report: DirectReport = { logs: [], monitorOnly: [] };
  const policy = new Uint8Array(b64url(enrollment.policy));
  const signers = new Map(enrollment.signers.map((s) => [signerKeyHash(s), s]));
  for (const [logKey, rawUrl] of Object.entries(enrollment.logs ?? {})) {
    const url = rawUrl.replace(/\/+$/, "");
    const own = (state.sigsum[url] ??= { frontier: { size: 0, hashes: [] }, leaves: {} });
    const frontier = Frontier.from(own.frontier);
    const head = await sigsumTreeHead(url, b64url(logKey), policy);
    log(`${url}: tree head at ${head.size} leaves verified; walked ${frontier.size}`);
    let sinceSave = 0;
    for await (const leaf of sigsumLeaves(url, frontier.size, head.size)) {
      frontier.append(sigsumLeafHash(leaf));
      if (signers.has(leaf.keyHash.toString("hex"))) own.leaves[leaf.index] = leaf.checksum.toString("hex");
      if (++sinceSave === 4096) {
        own.frontier = frontier.toJSON();
        await saveDirectState(options.stateFile, state);
        sinceSave = 0;
      }
    }
    own.frontier = frontier.toJSON();
    await saveDirectState(options.stateFile, state);
    if (!frontier.root().equals(head.root)) throw failed(`${url}: the leaves do not hash to the signed root at size ${head.size}`);

    const name = options.monitorLogs[url] ?? url;
    const monitor = options.monitor.type === "sigsum" ? options.monitor.signers.flatMap((s) => s.leaves.filter((l) => l.log === name).map((l) => ({ index: l.index, label: l.checksum }))) : [];
    const found = new Map(Object.entries(own.leaves).map(([index, checksum]) => [Number(index), checksum]));
    report.logs.push({ log: name, url, size: head.size, walked: head.size, matches: found.size, ...compare(found, head.size, monitor) });
  }
  return report;
}

export async function auditDirect(enrollment: Enrollment, state: DirectState, options: DirectOptions): Promise<DirectReport> {
  return enrollment.type === EnrollmentTypes.Sigstore ? walkRekorV2(enrollment, state, options) : walkSigsum(enrollment, state, options);
}

export function formatDirect({ logs, monitorOnly }: DirectReport): string {
  const out: string[] = [];
  for (const r of logs) {
    const pct = r.size ? String(Math.floor((1000 * r.walked) / r.size) / 10) : "100"; // floor: 99.97% must not read as done
    out.push(`Log:     ${r.log}  ${r.url}`);
    out.push(`  head ${r.size} entries, signed and verified; walked ${r.walked} (${pct}%); ${r.matches} match the enrollment`);
    out.push(`  monitor: ${r.agree} agree, ${r.onlyInLog.length} only in the log, ${r.onlyInMonitor.length} only in the monitor${r.beyondWalk ? `, ${r.beyondWalk} beyond the walk` : ""}`);
    for (const l of r.onlyInLog) out.push(`    only in the log:     ${l}`);
    for (const l of r.onlyInMonitor) out.push(`    only in the monitor: ${l}`);
  }
  for (const name of monitorOnly) out.push(`Log:     ${name}  monitor only (no tile API to walk)`);
  out.push(directIsBroken({ logs, monitorOnly }) ? "Direct:  NOT OK, the logs and the monitor disagree" : "Direct:  OK, the logs and the monitor agree on everything walked");
  return out.join("\n") + "\n";
}

// ---------------------------------------------------------------------------
// --fetch: from each logged signature to the digest it carries

// The monitor does not return digests, so they come from the logs themselves: a Rekor v2 entry from its tile, a
// Rekor v1 entry from the API, a Sigsum leaf as its checksum. Keyed by digest: several signatures may cover one manifest.
export async function signedDigests(enrollment: Enrollment, report: AuditReport, monitorLogs: Record<string, string>, direct?: DirectState): Promise<Map<string, string[]>> {
  const digests = new Map<string, string[]>();
  const add = (digest: string, label: string) => digests.set(digest, [...(digests.get(digest) ?? []), label]);
  if (report.type === "sigsum") {
    for (const s of report.signers) for (const l of s.leaves) add(l.checksum, `${l.log}/${l.index}`);
    return digests;
  }
  const hostOfName = Object.fromEntries(Object.entries(monitorLogs).map(([host, name]) => [name, host]));
  const tlogs = (enrollment as SigstoreEnrollment).trusted_root as { tlogs: TrustedLog[] };
  const shards = new Map<string, Promise<{ rekor: RekorV2; size: number } | null>>();
  for (const e of report.entries) {
    const label = `${e.log}/${e.log_index}`;
    const walked = direct?.rekor[hostOfName[e.log] ?? e.log]?.entries[e.log_index]?.artifact;
    if (walked) {
      add(walked, label);
      continue;
    }
    const tlog = tlogs.tlogs.find((t) => hostOf(t.baseUrl) === (hostOfName[e.log] ?? e.log));
    if (!tlog) throw external(`${label}: the enrollment's trusted root has no log at ${hostOfName[e.log] ?? e.log}`);
    const base = tlog.baseUrl.replace(/\/+$/, "");
    if (!shards.has(base)) {
      const rekor = new RekorV2(`${base}/api/v2`, hostOf(base), Buffer.from(tlog.publicKey.rawBytes, "base64"));
      shards.set(base, servesTiles(rekor.url).then(async (tiles) => (tiles ? { rekor, size: (await rekor.checkpoint()).size } : null)));
    }
    const shard = await shards.get(base)!;
    if (shard) {
      const entry = (await shard.rekor.bundle(Math.floor(e.log_index / WIDTH), shard.size))[e.log_index % WIDTH];
      add(entrySigners(entry)[0].artifact, label);
    } else {
      const answer = await fetchJson(`${base}/api/v1/log/entries?logIndex=${e.log_index}`);
      const body = JSON.parse(Buffer.from((Object.values(answer)[0] as { body: string }).body, "base64").toString());
      const digest = body.spec?.data?.hash?.value ?? body.spec?.payloadHash?.value;
      if (!digest) throw external(`${label}: cannot read the digest of a Rekor v1 ${body.kind} entry`);
      add(digest, label);
    }
  }
  return digests;
}

export const directIsBroken = ({ logs }: DirectReport): boolean => logs.some((r) => r.onlyInLog.length || r.onlyInMonitor.length);
