// Spec auditing.md sections 2.3 and 3, for `webcat audit --fetch`: recover the manifest behind a log entry from the
// site's history (the file name is the digest the entry carries, for Sigstore and Sigsum alike), check the release
// archive its `artifact` names against it (availability), and clone its `source` at the tag (reproducibility, whose
// build step the spec still leaves TODO).
import { spawn } from "node:child_process";
import { mkdir, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import { WELL_KNOWN_PATH } from "./chain.js";
import { gitClone } from "./git.js";
import { manifestFileName } from "./history.js";
import { type ManifestContent, type ManifestDocument, scanDirectory } from "./manifest.js";
import { type Enrollment, EnrollmentTypes } from "./enrollment.js";
import { causeOf, ensureObject, external } from "./utils.js";

export interface Provenance {
  digest: string;
  file: string;                    // the history file name
  manifest: string;                // "published" or what is wrong with it
  version?: string;
  artifact?: { url: string; status: string };
  source?: { url: string; tag: string; status: string };
}

const exists = (p: string): Promise<boolean> => stat(p).then(() => true, () => false);

function untar(archive: string, into: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const tar = spawn("tar", ["-xzf", archive, "-C", into], { stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    tar.stderr.on("data", (d) => (stderr += d));
    tar.on("error", (err) => reject(external(`failed to run tar: ${causeOf(err)}`)));
    tar.on("exit", (code) => (code === 0 ? resolve() : reject(external(`failed to run tar: ${stderr.trim() || `exit code ${code}`}`))));
  });
}

// Section 3.1: every path in `files` present and hashing to its value; extra files are ignored. A directory entry
// (manifest.md 1.1) names the document the server serves for it, so the archive must hold that document beneath it.
async function compareArchive(manifest: ManifestContent, site: string): Promise<string> {
  const scan = await scanDirectory(site, { includeDotfiles: true });
  const problems: string[] = [];
  for (const [file, hash] of Object.entries(manifest.files ?? {})) {
    if (file.endsWith("/")) {
      if (![...scan.files].some(([p, h]) => p.startsWith(file) && h === hash)) problems.push(`${file} serves no document found beneath it`);
      continue;
    }
    const got = scan.files.get(file);
    if (got === undefined) problems.push(`${file} missing`);
    else if (got !== hash) problems.push(`${file} differs`);
  }
  for (const hash of manifest.wasm ?? []) if (!scan.wasm.has(hash)) problems.push(`wasm ${hash} missing`);
  const count = Object.keys(manifest.files ?? {}).length + (manifest.wasm?.length ?? 0);
  return problems.length ? `${problems.length} of ${count} paths fail: ${problems.slice(0, 5).join("; ")}${problems.length > 5 ? "; …" : ""}` : `available, ${count} paths match the manifest`;
}

// Downloads are kept under <dir>/<domain>/<version>/ and reused on the next run.
export async function fetchProvenance(domain: string, enrollment: Enrollment, digest: string, dir: string): Promise<Provenance> {
  const file = `manifest.${enrollment.type === EnrollmentTypes.Sigsum ? "sigsum" : "sigstore"}.${digest}.json`;
  const url = `https://${domain}${path.posix.dirname(WELL_KNOWN_PATH)}/${file}`;
  const result: Provenance = { digest, file, manifest: "recovered" };
  const response = await fetch(url).catch((err) => {
    throw external(`failed to fetch ${url}: ${causeOf(err)}`);
  });
  if (response.status === 404) return { ...result, manifest: "not in the site's history: the log holds a signature the site does not account for" };
  if (!response.ok) throw external(`failed to fetch ${url}: HTTP ${response.status}`);
  // Read, not validated: the file name proves this is what was signed, whatever manifest schema it follows.
  let document: ManifestDocument;
  try {
    const parsed = ensureObject(await response.json(), "manifest");
    document = { manifest: ensureObject(parsed.manifest, "manifest.manifest") as unknown as ManifestContent, signatures: parsed.signatures as ManifestDocument["signatures"] };
  } catch (err) {
    return { ...result, manifest: `does not parse: ${causeOf(err)}` };
  }
  if (manifestFileName(enrollment, document) !== file) return { ...result, manifest: "does not hash to its file name" };
  const { version, artifact, source } = document.manifest;
  if (typeof version !== "string" || !version) return { ...result, manifest: "has no version" };
  result.version = version;
  const home = path.join(dir, domain, version);
  await mkdir(home, { recursive: true });
  await writeFile(path.join(home, file), JSON.stringify(document, null, 2));

  if (artifact) {
    const artifactUrl = artifact.replace(/\$\{version\}/g, version);
    const archive = path.join(home, path.basename(new URL(artifactUrl).pathname) || "artifact");
    const site = path.join(home, "site");
    try {
      if (!(await exists(archive))) {
        const r = await fetch(artifactUrl);
        if (!r.ok) throw external(`HTTP ${r.status}`);
        await writeFile(archive, Buffer.from(await r.arrayBuffer()));
      }
      await mkdir(site, { recursive: true });
      await untar(archive, site);
      result.artifact = { url: artifactUrl, status: await compareArchive(document.manifest, site) };
    } catch (err) {
      result.artifact = { url: artifactUrl, status: `not fetched: ${causeOf(err)}` };
    }
  }
  if (source) {
    const checkout = path.join(home, "source");
    result.source = { url: source, tag: version, status: "cloned; rebuilding it is TODO in the spec" };
    if (!(await exists(checkout))) await gitClone(source, version, checkout).catch((err) => (result.source!.status = `not cloned: ${causeOf(err)}`));
  }
  return result;
}

export function formatProvenance(items: Array<Provenance & { entries: string[] }>, dir: string): string {
  const out = [`Fetched: into ${dir}`];
  for (const p of items) {
    out.push(`  ${p.file.replace(p.digest, p.digest.slice(0, 16) + "…")}${p.version ? `  ${p.version}` : ""}  signed in ${p.entries.join(", ")}`);
    out.push(`    manifest: ${p.manifest}`);
    if (p.artifact) out.push(`    artifact: ${p.artifact.url}  ${p.artifact.status}`);
    if (p.source) out.push(`    source:   ${p.source.url} at ${p.source.tag}  ${p.source.status}`);
    if (p.manifest === "recovered" && !p.artifact && !p.source) out.push("    cannot be audited: the manifest declares neither artifact nor source");
  }
  return out.join("\n") + "\n";
}

export const provenanceIsBroken = (items: Provenance[]): boolean =>
  items.some((p) => p.manifest !== "recovered" || (p.artifact && !p.artifact.status.startsWith("available")));
