import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import * as path from "node:path";
import { parseScanOutput } from "./parse";
import type { ScanOutput } from "./types";

export interface RunOptions {
  cliPath: string;
  root: string;
  tools: string;
  timeoutMs: number;
  /** Plan §36's content-addressed result cache: reuses a prior run's results for files this
   * workspace hasn't touched since, instead of rescanning the whole tree on every edit. */
  cacheDir?: string;
  signal?: AbortSignal;
  log?: (line: string) => void;
}

const TOOL_LIST = /^[a-z][a-z0-9-]*(,[a-z][a-z0-9-]*)*$/;

export function buildArgs(root: string, tools: string, outFile: string, cacheDir?: string): string[] {
  if (!TOOL_LIST.test(tools)) throw new Error(`Invalid scanner list: ${JSON.stringify(tools.slice(0, 80))}`);
  const args = ["scan", root, "--tools", tools, "--format", "json"];
  if (cacheDir) args.push("--cache-dir", cacheDir);
  // --output last, always: callers (including the test fixtures' fake CLI) rely on the last
  // argument being the output file.
  args.push("--output", outFile);
  return args;
}

/** Runs `sekurova scan` without a shell (arguments are never interpreted) and returns parsed findings. */
export async function runScan(opts: RunOptions): Promise<ScanOutput> {
  const dir = await mkdtemp(path.join(tmpdir(), "sekurova-vscode-"));
  const outFile = path.join(dir, "scan.json");
  try {
    const args = buildArgs(opts.root, opts.tools, outFile, opts.cacheDir);
    opts.log?.(`$ ${opts.cliPath} ${args.join(" ")}`);
    await new Promise<void>((resolve, reject) => {
      const child = execFile(
        opts.cliPath,
        args,
        { timeout: opts.timeoutMs, signal: opts.signal, maxBuffer: 8 * 1024 * 1024, windowsHide: true },
        (err, _stdout, stderr) => {
          if (stderr) opts.log?.(stderr.trim());
          if (!err) return resolve();
          const e = err as Error & { killed?: boolean; code?: string | number };
          if (e.name === "AbortError") return reject(new Error("Scan cancelled."));
          if (e.code === "ENOENT")
            return reject(new Error(`Could not run "${opts.cliPath}". Install Sekurova or set sekurova.cliPath.`));
          if (e.killed) return reject(new Error(`Scan timed out after ${Math.round(opts.timeoutMs / 1000)} s.`));
          if (e.code === 2) return reject(new Error(`Sekurova could not read the source: ${stderr.trim() || "see output"}`));
          reject(new Error(`Sekurova exited with code ${String(e.code)}. See the Sekurova output for details.`));
        },
      );
      child.on("error", () => undefined); // reported through the callback
    });
    return parseScanOutput(await readFile(outFile, "utf8"));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
