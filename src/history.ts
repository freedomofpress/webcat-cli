// The well-known directory as an append-only ledger (spec server.md section 1): hash-named files are written once
// and never change; enrollment.json, bundle.json and bundle-prev.json are the current pointers derived from them.
import { execFile, spawn } from "node:child_process";
import { mkdir, mkdtemp, readFile, readdir, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { gzipSync } from "node:zlib";
import { WebcatError, WebcatErrorCode } from "@freedomofpress/webcat/webcat/interfaces/errors";
import { type BundleDocument, parseBundleObject, verifyBundle } from "./bundle.js";
import { enrollmentHashHex } from "./chain.js";
import { type Enrollment, EnrollmentTypes, parseEnrollmentObject } from "./enrollment.js";
import { type ManifestDocument, canonicalizeManifestBody, parseManifestDocumentObject, scanDirectory } from "./manifest.js";
import { causeOf, describeWebcatError, external, fetchOk, invalid, log, sha256, toBase64Url } from "./utils.js";

export const WELL_KNOWN_DIR = ".well-known/webcat";
// History records were valid when published; the CSP rules of the current extension do not decide what is kept.
const RECORD = { policy: false };
export const HASH_FILE = /^(enrollment|manifest\.sigsum|manifest\.sigstore)\.([0-9a-f]{64})\.json$/;
// Each fallback document of a manifest, under its base64url hash (spec manifest.md fallback_hashes).
export const HASHES_DIR = "hashes";

export const enrollmentHash = enrollmentHashHex;
export const enrollmentFileName = (enrollment: Enrollment): string => `enrollment.${enrollmentHash(enrollment)}.json`;

// Sigsum: the leaf checksum, sha256 of the submitted message (itself sha256 of the canonical manifest).
// Sigstore: the artifact digest in the Rekor entry, sha256 of the canonical manifest.
function manifestDigestHex(kind: "manifest.sigsum" | "manifest.sigstore", document: ManifestDocument): string {
  const digest = sha256(canonicalizeManifestBody(document));
  return (kind === "manifest.sigsum" ? sha256(digest) : digest).toString("hex");
}
export function manifestFileName(enrollment: Enrollment, document: ManifestDocument): string {
  const kind = enrollment.type === EnrollmentTypes.Sigsum ? "manifest.sigsum" : "manifest.sigstore";
  return `${kind}.${manifestDigestHex(kind, document)}.json`;
}

// Writes a hash-named file once; the same content again is a no-op, different content is a mistake.
export async function writeOnce(dir: string, name: string, content: string | Buffer): Promise<boolean> {
  const file = path.join(dir, name);
  const existing = await readFile(file).catch(() => null);
  if (existing !== null) {
    if (!existing.equals(Buffer.from(content))) {
      throw invalid(`${file} already exists with different content; history files must not change (spec server.md section 1)`);
    }
    return false;
  }
  await mkdir(dir, { recursive: true });
  await writeFile(file, content);
  return true;
}

const pretty = (value: unknown): string => JSON.stringify(value, null, 2) + "\n";

// Writes a pointer file when its content differs; returns the path when it was written.
async function writePointer(dir: string, name: string, content: string): Promise<string[]> {
  const file = path.join(dir, name);
  if ((await readFile(file, "utf8").catch(() => null)) === content) return [];
  await mkdir(dir, { recursive: true });
  await writeFile(file, content);
  return [file];
}

// enrollment.json plus its hash-named copy. enrollment.json is what the oracles observe; it must be the enrollment
// the bundle carries (a migration changes it).
export async function publishEnrollment(dir: string, enrollment: Enrollment): Promise<string[]> {
  const copy = (await writeOnce(dir, enrollmentFileName(enrollment), pretty(enrollment))) ? [path.join(dir, enrollmentFileName(enrollment))] : [];
  return [...copy, ...(await writePointer(dir, "enrollment.json", pretty(enrollment)))];
}

// The fallback documents listed in the manifest, copied from the built site into hashes/<hash>. Without the site
// directory they cannot be found, and the operator is told what to publish.
export async function publishFallbacks(dir: string, document: ManifestDocument, siteDirectory?: string): Promise<string[]> {
  const hashes = document.manifest.fallback_hashes ?? [];
  if (hashes.length === 0) return [];
  if (siteDirectory === undefined) {
    log(`Warning: publish each fallback document at ${WELL_KNOWN_DIR}/${HASHES_DIR}/<hash> (${hashes.join(", ")}); pass --directory to do it here`);
    return [];
  }
  const scan = await scanDirectory(siteDirectory, { includeDotfiles: true });
  const written: string[] = [];
  for (const hash of hashes) {
    const found = [...scan.files].find(([, h]) => h === hash)?.[0];
    if (found === undefined) throw invalid(`fallback ${hash} of the manifest is not a file in ${siteDirectory}`);
    if (await writeOnce(path.join(dir, HASHES_DIR), hash, await readFile(path.join(siteDirectory, found)))) written.push(path.join(dir, HASHES_DIR, hash));
  }
  return written;
}

// bundle.json plus the hash-named manifest file; the previous bundle becomes bundle-prev.json when the enrollment changed.
export async function publishBundle(dir: string, enrollment: Enrollment, document: ManifestDocument, siteDirectory?: string): Promise<string[]> {
  const written = await publishFallbacks(dir, document, siteDirectory);
  const manifestName = manifestFileName(enrollment, document);
  if (await writeOnce(dir, manifestName, pretty({ manifest: document.manifest, signatures: document.signatures }))) written.push(path.join(dir, manifestName));
  written.push(...(await publishEnrollment(dir, enrollment)));
  const current = path.join(dir, "bundle.json");
  const previous = await readFile(current, "utf8").catch(() => null);
  if (previous !== null) {
    // The bundle being replaced is history too: one taken from the site has no hash-named files yet.
    const raw = JSON.parse(previous);
    const prior = parseBundleObject(raw, current, RECORD);
    if (await writeOnce(dir, enrollmentFileName(prior.enrollment), pretty(prior.enrollment))) written.push(path.join(dir, enrollmentFileName(prior.enrollment)));
    const priorName = manifestFileName(prior.enrollment, prior.manifest);
    if (await writeOnce(dir, priorName, pretty({ manifest: raw.manifest, signatures: raw.signatures }))) written.push(path.join(dir, priorName));
    if (enrollmentHash(prior.enrollment) !== enrollmentHash(enrollment)) {
      // Clients whose list still names the previous enrollment read bundle-prev.json. This release's manifest under
      // that enrollment describes the files deployed with it, so it goes there whenever its signatures satisfy that
      // enrollment (the same signers under a refreshed root or schema); otherwise the previous bundle stays as it was.
      // A manifest signed for another type than the previous enrollment's (Sigsum to Sigstore) cannot be carried.
      const carried = await verifyBundle({ enrollment: prior.enrollment, manifest: document }).then(
        (result) => !(result instanceof WebcatError),
        () => false,
      );
      if (carried) {
        const name = manifestFileName(prior.enrollment, document);
        if (await writeOnce(dir, name, pretty({ manifest: document.manifest, signatures: document.signatures }))) written.push(path.join(dir, name));
        await writeFile(path.join(dir, "bundle-prev.json"), pretty({ enrollment: prior.enrollment, manifest: document.manifest, signatures: document.signatures }));
      } else {
        await rename(current, path.join(dir, "bundle-prev.json"));
      }
      written.push(path.join(dir, "bundle-prev.json"));
      log(`Enrollment changed: bundle-prev.json ${carried ? "serves this release under the previous enrollment" : "keeps the previous bundle"} until the chain promotes ${enrollmentHash(enrollment)}`);
    }
  }
  written.push(...(await writePointer(dir, "bundle.json", pretty({ enrollment, manifest: document.manifest, signatures: document.signatures }))));
  return written;
}

// The enrollment the site serves is the one the chain follows, so a working tree without enrollment.json takes it from
// there before anything is signed or inherited: an enrollment change is then a deploy of that one file, not a commit.
export async function takeServedEnrollment(dir: string, origin: string): Promise<boolean> {
  const pointer = path.join(dir, "enrollment.json");
  if ((await readFile(pointer, "utf8").catch(() => null)) !== null) return false;
  const url = `${origin.replace(/\/+$/, "")}/${WELL_KNOWN_DIR}/enrollment.json`;
  const response = await fetch(url).catch((err) => {
    throw external(`failed to fetch ${url}: ${causeOf(err)}`);
  });
  if (!response.ok) return false;
  let enrollment: Enrollment;
  try {
    enrollment = parseEnrollmentObject(JSON.parse(await response.text()), { legacy: true });
  } catch {
    return false; // a catch-all page
  }
  await mkdir(dir, { recursive: true });
  await writeFile(pointer, pretty(enrollment));
  return true;
}

// The release the site serves, from its bundle: the version and, when the manifest declares artifact, the archive
// URL for it. That archive carries the well-known directory of its time, which the next release inherits.
export type ServedRelease = { version: string; archiveUrl: string | null; bundle: BundleDocument; text: string };
export async function servedRelease(origin: string): Promise<ServedRelease | null> {
  const url = `${origin.replace(/\/+$/, "")}/${WELL_KNOWN_DIR}/bundle.json`;
  const response = await fetch(url).catch((err) => {
    throw external(`failed to fetch ${url}: ${causeOf(err)}`);
  });
  if (!response.ok) return null;
  const text = await response.text();
  let bundle: BundleDocument;
  try {
    bundle = parseBundleObject(JSON.parse(text), url, RECORD);
  } catch {
    return null; // a catch-all page
  }
  const { version, artifact } = bundle.manifest.manifest;
  return { version: String(version), archiveUrl: artifact ? artifact.replace(/\$\{version\}/g, String(version)) : null, bundle, text };
}

// A site with no archive to inherit still serves a bundle, and the history starts there: taken as bundle.json with
// the fallbacks it lists, it becomes bundle-prev.json when the enrollment changes, so clients whose list still names
// the old enrollment keep verifying through the chain's cool-down. Only a bundle the extension would accept, expired
// or not, and never over the working tree's own.
export async function takeServedBundle(dir: string, origin: string, served: ServedRelease): Promise<boolean> {
  const pointer = path.join(dir, "bundle.json");
  if ((await readFile(pointer, "utf8").catch(() => null)) !== null) return false;
  const result = await verifyBundle(served.bundle);
  if (result instanceof WebcatError && result.code !== WebcatErrorCode.Manifest.EXPIRED) {
    log(`Warning: the served bundle does not verify under its own enrollment (${describeWebcatError(result)}); not taken as bundle-prev.json`);
    return false;
  }
  for (const hash of served.bundle.manifest.manifest.fallback_hashes ?? []) {
    const url = `${origin.replace(/\/+$/, "")}/${WELL_KNOWN_DIR}/${HASHES_DIR}/${hash}`;
    const body = Buffer.from(await (await fetchOk(url)).arrayBuffer());
    if (toBase64Url(sha256(body)) !== hash) throw invalid(`${url} does not hash to its name`);
    await writeOnce(path.join(dir, HASHES_DIR), hash, body);
  }
  await writeFile(pointer, served.text);
  return true;
}

// bundle-prev.json serves clients that still hold the old enrollment: the chain's cool-down, then everyone whose list
// has not caught up. Once it has expired no client can accept it, so only then is it removed; its hash-named files
// stay in the history. One the extension no longer reads at all (an enrollment before claims) goes the same way.
export async function dropExpiredPrevious(dir: string): Promise<boolean> {
  const previous = path.join(dir, "bundle-prev.json");
  const text = await readFile(previous, "utf8").catch(() => null);
  if (text === null) return false;
  let bundle: BundleDocument;
  try {
    bundle = parseBundleObject(JSON.parse(text), previous, RECORD);
  } catch (err) {
    log(`${previous} is not a bundle the extension reads (${causeOf(err)})`);
    await rm(previous);
    return true;
  }
  const result = await verifyBundle(bundle);
  if (!(result instanceof WebcatError && result.code === WebcatErrorCode.Manifest.EXPIRED)) return false;
  await rm(previous);
  return true;
}

// Everything that must hold inside the directory.
export async function checkHistory(dir: string): Promise<string[]> {
  const problems: string[] = [];
  const names = await readdir(dir).catch(() => null);
  if (names === null) return [`${dir} does not exist`];
  // hashes/<hash>: the content must hash to the name.
  for (const name of await readdir(path.join(dir, HASHES_DIR)).catch(() => [] as string[])) {
    const actual = toBase64Url(sha256(await readFile(path.join(dir, HASHES_DIR, name))));
    if (actual !== name) problems.push(`${HASHES_DIR}/${name}: content hashes to ${actual}, not to its name`);
  }
  for (const name of names) {
    const m = HASH_FILE.exec(name);
    if (!m) continue;
    const text = await readFile(path.join(dir, name), "utf8");
    let actual: string;
    try {
      const parsed = JSON.parse(text);
      actual = m[1] === "enrollment" ? enrollmentHash(parseEnrollmentObject(parsed, { legacy: true })) : manifestDigestHex(m[1] as "manifest.sigsum" | "manifest.sigstore", parseManifestDocumentObject(parsed, RECORD));
    } catch (err) {
      problems.push(`${name}: does not parse (${causeOf(err)})`);
      continue;
    }
    if (actual !== m[2]) problems.push(`${name}: content hashes to ${actual}, not to its name`);
  }
  for (const [pointer, part] of [["enrollment.json", "enrollment"], ["bundle.json", "bundle"], ["bundle-prev.json", "bundle"]] as const) {
    const text = await readFile(path.join(dir, pointer), "utf8").catch(() => null);
    if (text === null) continue;
    try {
      const parsed = JSON.parse(text);
      const enrollment = parseEnrollmentObject(part === "enrollment" ? parsed : parsed.enrollment, { legacy: true });
      if (!names.includes(enrollmentFileName(enrollment))) problems.push(`${pointer}: its enrollment has no ${enrollmentFileName(enrollment)}`);
      if (part === "bundle") {
        const document = parseManifestDocumentObject({ manifest: parsed.manifest, signatures: parsed.signatures }, RECORD);
        const expected = manifestFileName(enrollment, document);
        const stored = await readFile(path.join(dir, expected), "utf8").catch(() => null);
        if (stored === null) problems.push(`${pointer}: its manifest has no ${expected}`);
        else if (stored !== pretty({ manifest: parsed.manifest, signatures: parsed.signatures })) problems.push(`${pointer}: ${expected} differs from the manifest and signatures in the bundle`);
        for (const hash of document.manifest.fallback_hashes ?? []) {
          const served = await readFile(path.join(dir, HASHES_DIR, hash)).catch(() => null);
          if (served === null) problems.push(`${pointer}: its manifest lists fallback ${hash} but ${HASHES_DIR}/${hash} is missing`);
        }
      }
    } catch (err) {
      problems.push(`${pointer}: ${causeOf(err)}`);
    }
  }
  return problems;
}

export function tar(args: string[]): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn("tar", args, { stdio: ["ignore", "inherit", "inherit"] });
    child.on("error", (err) => reject(external(`failed to run tar: ${causeOf(err)}`)));
    child.on("exit", (code) => (code === 0 ? resolve() : reject(external(`failed to run tar: exit code ${code}`))));
  });
}

// The release archive is the web root with the well-known directory inside, so the next release can inherit it.
export async function archiveRelease(archive: string, siteDirectory: string, dir: string): Promise<void> {
  const base = path.resolve(dir, "../..");
  const plain = `${archive}.tar`;
  // Two steps: an exclude pattern given with the first directory would also drop the entry appended from the second.
  await tar(["-cf", plain, "-C", siteDirectory, `--exclude=./${WELL_KNOWN_DIR}`, "--exclude=./.git", "."]); // a site served from its repository root
  await tar(["-rf", plain, "-C", base, path.relative(base, path.resolve(dir))]);
  await writeFile(archive, gzipSync(await readFile(plain)));
  await rm(plain, { force: true });
}

// Downloads and extracts a release archive; the caller removes the directory when done.
async function fetchArchive(archiveUrl: string): Promise<{ site: string; wellKnown: string; cleanup: () => Promise<void> }> {
  const work = await mkdtemp(path.join(tmpdir(), "webcat-archive-"));
  try {
    const archive = path.join(work, "release.tgz");
    await writeFile(archive, new Uint8Array(await (await fetchOk(archiveUrl)).arrayBuffer()));
    // Only regular files and directories under relative paths: no symlinks to extract through, nothing outside site/.
    const list = (flags: string) => promisify(execFile)("tar", [flags, archive]).then((r) => r.stdout.split("\n").filter(Boolean), (err) => { throw external(`failed to run tar: ${causeOf(err)}`); });
    const [names, verbose] = await Promise.all([list("-tzf"), list("-tvzf")]);
    names.forEach((name, i) => {
      if (!/^[-d]/.test(verbose[i] ?? "") || path.isAbsolute(name) || name.split("/").includes("..")) throw invalid(`${archiveUrl}: refusing to extract ${name}: only regular files under relative paths are extracted`);
    });
    const site = path.join(work, "site");
    await mkdir(site);
    await tar(["-xzf", archive, "-C", site]);
    return { site, wellKnown: path.join(site, WELL_KNOWN_DIR), cleanup: () => rm(work, { recursive: true, force: true }) };
  } catch (err) {
    await rm(work, { recursive: true, force: true });
    throw err;
  }
}

// Spec manifest.md section 3 and auditing.md 3.1: every path in files is in the directory and hashes as the manifest says.
async function verifyArchiveFiles(site: string, document: ManifestDocument): Promise<string[]> {
  const scan = await scanDirectory(site, { includeDotfiles: true });
  const problems: string[] = [];
  for (const [file, hash] of Object.entries(document.manifest.files)) {
    if (file.endsWith("/")) {
      if (![...scan.files].some(([name, value]) => name.startsWith(file) && value === hash)) {
        problems.push(`${file} serves no document found beneath it`);
      }
      continue;
    }
    // With clean_urls both /page and /page.html name the same file. A real /page always wins.
    const actual = scan.files.get(file) ?? (document.manifest.files[file + ".html"] === hash ? scan.files.get(file + ".html") : undefined);
    problems.push(...(actual === undefined ? [`${file} is missing`] : actual !== hash ? [`${file} hashes to ${actual}, the manifest says ${hash}`] : []));
  }
  for (const hash of document.manifest.wasm ?? []) if (!scan.wasm.has(hash)) problems.push(`wasm ${hash} missing`);
  return problems;
}

// The pointers a history is inherited from must be bundles the extension accepted: signed by their own enrollment's
// signers. Only EXPIRED passes among the verifier's errors, since it comes after the signature checks and a history
// legitimately holds releases older than max_age. Returns bundle.json's manifest.
async function assertSignedPointers(dir: string, subject: string): Promise<ManifestDocument> {
  let current: BundleDocument | undefined;
  for (const name of ["bundle.json", "bundle-prev.json"]) {
    const text = await readFile(path.join(dir, name), "utf8").catch(() => null);
    if (text === null) continue;
    const bundle = parseBundleObject(JSON.parse(text), `${subject} ${name}`, RECORD);
    const result = await verifyBundle(bundle);
    if (result instanceof WebcatError && result.code !== WebcatErrorCode.Manifest.EXPIRED) {
      throw invalid(`${subject}: ${name} does not verify under its own enrollment (${describeWebcatError(result)}); not inheriting its history`);
    }
    if (name === "bundle.json") current = bundle;
  }
  if (!current) throw invalid(`${subject}: no bundle.json`);
  return current.manifest;
}

// Release n inherits the well-known directory from release n-1's archive: hash-named files, fallback documents and the
// bundle pointers. The archive is first checked against the manifest it ships and its own hash-named files, so a
// release only inherits history from a predecessor that was what it claimed.
export async function inheritHistory(dir: string, archiveUrl: string): Promise<string[]> {
  const { site, wellKnown: previous, cleanup } = await fetchArchive(archiveUrl);
  try {
    const bundleText = await readFile(path.join(previous, "bundle.json"), "utf8").catch(() => null);
    if (bundleText === null) {
      log(`Warning: ${archiveUrl} carries no ${WELL_KNOWN_DIR}/bundle.json; nothing to inherit`);
      return [];
    }
    const document = await assertSignedPointers(previous, archiveUrl);
    const mismatched = await verifyArchiveFiles(site, document);
    if (mismatched.length > 0) {
      throw invalid(`${archiveUrl}: ${mismatched[0].split(" ")[0]} is missing or does not hash as the manifest of release ${document.manifest.version} says; not inheriting its history`);
    }
    const problems = await checkHistory(previous);
    if (problems.length > 0) throw invalid(`${archiveUrl}: ${WELL_KNOWN_DIR} is inconsistent: ${problems.join("; ")}`);
    return await copyHistory(previous, dir); // await: the finally below removes the source once the copy is done, not before
  } finally {
    await cleanup();
  }
}

// Hash-named files and fallbacks are written once; the pointers are taken over as they are.
async function copyHistory(from: string, dir: string): Promise<string[]> {
  const written: string[] = [];
  await mkdir(dir, { recursive: true });
  for (const name of await readdir(from)) {
    const content = await readFile(path.join(from, name), "utf8").catch(() => null);
    if (content === null) continue;
    if (HASH_FILE.test(name)) {
      if (await writeOnce(dir, name, content)) written.push(path.join(dir, name));
    } else if (name === "bundle.json" || name === "bundle-prev.json") {
      await writeFile(path.join(dir, name), content);
      written.push(path.join(dir, name));
    } else if (name === "enrollment.json" && (await readFile(path.join(dir, name), "utf8").catch(() => null)) === null) {
      // The pointer the oracles observe: a copy already in the working tree wins (an enrollment change), else the inherited one.
      await writeFile(path.join(dir, name), content);
      written.push(path.join(dir, name));
    }
  }
  for (const name of await readdir(path.join(from, HASHES_DIR)).catch(() => [] as string[])) {
    const content = await readFile(path.join(from, HASHES_DIR, name), "utf8");
    if (await writeOnce(path.join(dir, HASHES_DIR), name, content)) written.push(path.join(dir, HASHES_DIR, name));
  }
  return written;
}
