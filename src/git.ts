// Thin git wrappers. Every reader returns null when git is unavailable or the answer does not exist,
// so callers can fall back to asking; writers fail loudly.
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { causeOf, external } from "./utils.js";

const execFileAsync = promisify(execFile);

async function git(args: string[], cwd?: string): Promise<string | null> {
  try {
    return (await execFileAsync("git", args, { cwd })).stdout.trim();
  } catch {
    return null;
  }
}

export const gitRoot = (cwd?: string): Promise<string | null> => git(["rev-parse", "--show-toplevel"], cwd);
// "M path" / "D path" / "A path" lines for a directory between a ref and the working tree.
export const gitChangedSince = async (ref: string, dir: string, cwd?: string): Promise<Array<[status: string, path: string]>> =>
  ((await git(["diff", "--name-status", "--no-renames", ref, "--", dir], cwd)) ?? "").split("\n").filter(Boolean).map((l) => l.split("\t") as [string, string]);

export async function gitStage(paths: string[], commitMessage?: string, cwd?: string): Promise<void> {
  try {
    await execFileAsync("git", ["add", "--", ...paths], { cwd });
    if (commitMessage) {
      await execFileAsync("git", ["commit", "-m", commitMessage, "--", ...paths], { cwd });
    }
  } catch (err) {
    throw external(`failed to run git: ${causeOf(err)}`);
  }
}
