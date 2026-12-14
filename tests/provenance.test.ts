// From a logged digest to the site's manifest and the release archive, with the site and the archive host faked.
import { afterEach, describe, expect, it, vi } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import type { Enrollment } from "../src/enrollment.js";
import { manifestFileName } from "../src/history.js";
import { parseManifestDocumentObject } from "../src/manifest.js";
import { fetchProvenance } from "../src/provenance.js";
import { sha256, toBase64Url } from "../src/utils.js";

const enrollment = { type: "sigstore" } as Enrollment;
let archiveBytes: Buffer;

async function release(): Promise<{ archive: Buffer; document: any; digest: string }> {
  const site = await mkdtemp(path.join(tmpdir(), "webcat-site-"));
  await writeFile(path.join(site, "index.html"), "<h1>hi</h1>");
  await writeFile(path.join(site, "style.css"), "h1{}");
  const archive = path.join(await mkdtemp(path.join(tmpdir(), "webcat-rel-")), "site.tgz");
  execFileSync("tar", ["-czf", archive, "-C", site, "."]);
  const file = (name: string) => toBase64Url(sha256(name === "index.html" ? "<h1>hi</h1>" : "h1{}"));
  const document = parseManifestDocumentObject({
    manifest: {
      version: "v1", artifact: "https://files.test/${version}/site.tgz", default_csp: "default-src 'none'", default_index: "index.html", default_fallback: "/index.html",
      files: { "/": file("index.html"), "/index.html": file("index.html"), "/style.css": file("style.css") }, wasm: [], extra_csp: {},
    },
  });
  const name = manifestFileName(enrollment, document);
  archiveBytes = await readFile(archive);
  return { archive: archiveBytes, document, digest: name.slice("manifest.sigstore.".length, -".json".length) };
}

describe("fetch", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("pulls the manifest by digest, the archive it names, and checks them against each other", async () => {
    const { archive, document, digest } = await release();
    const served = new Map<string, Response | (() => Response)>([
      [`https://example.org/.well-known/webcat/manifest.sigstore.${digest}.json`, () => new Response(JSON.stringify(document))],
      ["https://files.test/v1/site.tgz", () => new Response(new Uint8Array(archive))],
    ]);
    vi.stubGlobal("fetch", async (url: string) => (served.get(url) as () => Response)?.() ?? new Response("", { status: 404 }));
    const out = await mkdtemp(path.join(tmpdir(), "webcat-fetch-"));
    const got = await fetchProvenance("example.org", enrollment, digest, out);
    expect(got.manifest).toBe("recovered");
    expect(got.version).toBe("v1");
    expect(got.artifact).toEqual({ url: "https://files.test/v1/site.tgz", status: "available, 3 paths match the manifest" });
    expect(got.source).toBeUndefined();

    const tampered = parseManifestDocumentObject({ manifest: { ...document.manifest, files: { "/": toBase64Url(sha256("other")), "/index.html": toBase64Url(sha256("other")), "/missing.js": document.manifest.files["/index.html"] } } });
    const name = manifestFileName(enrollment, tampered).slice("manifest.sigstore.".length, -".json".length);
    served.set(`https://example.org/.well-known/webcat/manifest.sigstore.${name}.json`, () => new Response(JSON.stringify(tampered)));
    const bad = await fetchProvenance("example.org", enrollment, name, await mkdtemp(path.join(tmpdir(), "webcat-fetch-")));
    expect(bad.artifact?.status).toBe("3 of 3 paths fail: / serves no document found beneath it; /index.html differs; /missing.js missing"); // extra style.css is ignored

    expect((await fetchProvenance("example.org", enrollment, "0".repeat(64), out)).manifest).toMatch(/not in the site's history/);
    served.set(`https://example.org/.well-known/webcat/manifest.sigstore.${"1".repeat(64)}.json`, () => new Response(JSON.stringify(document)));
    expect((await fetchProvenance("example.org", enrollment, "1".repeat(64), out)).manifest).toBe("does not hash to its file name");
  });
});
