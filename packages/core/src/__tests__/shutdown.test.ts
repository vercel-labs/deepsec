import { type ChildProcess, spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

const OUTLAST_TSX_CLI_SIGNAL_RELAY_MS = 500;
const BLOCKED_CHILD_GIVES_UP_MS = 10_000;
const TSX_LOADER = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;
const REGISTER_HOOK = pathToFileURL(path.resolve(__dirname, "../run.ts")).href;
const SIGNALS_VIA_STDIN = process.platform === "win32";
const RELAY_SIGNALS_FROM_STDIN = SIGNALS_VIA_STDIN
  ? `process.stdin.on("data", (d) => { const signal = String(d).trim(); process.emit(signal, signal); });\n`
  : "";

const children: ChildProcess[] = [];

function spawnTsx(script: string, dataRoot: string) {
  const child = spawn(
    process.execPath,
    [
      "--import",
      TSX_LOADER,
      "--input-type=module",
      "--eval",
      `${RELAY_SIGNALS_FROM_STDIN}${script}`,
    ],
    {
      env: { ...process.env, DEEPSEC_DATA_ROOT: dataRoot },
      stdio: ["pipe", "pipe", "pipe"],
    },
  );
  children.push(child);
  return child;
}

function blockUntilReleased(releaseFile: string): string {
  return `
    const pause = new Int32Array(new SharedArrayBuffer(4));
    const giveUpAt = Date.now() + ${BLOCKED_CHILD_GIVES_UP_MS};
    while (!fs.existsSync(${JSON.stringify(releaseFile)}) && Date.now() < giveUpAt) {
      Atomics.wait(pause, 0, 0, 10);
    }
  `;
}

function sendSignal(child: ReturnType<typeof spawnTsx>, signal: NodeJS.Signals): void {
  if (SIGNALS_VIA_STDIN) child.stdin.write(`${signal}\n`);
  else child.kill(signal);
}

/**
 * Spawn a child node that:
 *   1. Writes a "running" RunMeta to a temp data dir.
 *   2. Calls `registerActiveRun(...)` so the shutdown handler is installed.
 *   3. Prints "READY" and idles via setInterval.
 *
 * The test then sends the requested signal and waits for exit, with a
 * hard timeout so a regression (handler suppresses default termination
 * without providing an exit path → hang) shows up as a clear failure
 * instead of a hung suite.
 */
function spawnShutdownChild(opts: {
  dataRoot: string;
  projectId: string;
  runId: string;
}): Promise<{ child: ReturnType<typeof spawnTsx>; ready: Promise<void> }> {
  const script = `
    import { registerActiveRun } from ${JSON.stringify(REGISTER_HOOK)};
    registerActiveRun(${JSON.stringify(opts.projectId)}, ${JSON.stringify(opts.runId)});
    process.stdout.write("READY\\n");
    // Keep the event loop alive so SIGINT actually has work to do.
    setInterval(() => {}, 1000);
  `;
  const child = spawnTsx(script, opts.dataRoot);
  return Promise.resolve({ child, ready: waitForReady(child) });
}

function waitForReady(child: ReturnType<typeof spawnTsx>): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    let buf = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      buf += chunk.toString();
      if (buf.includes("READY")) resolve();
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString();
    });
    child.on("error", reject);
    child.on("close", (code, signal) => {
      if (!buf.includes("READY")) {
        reject(new Error(`child exited before READY (code=${code} signal=${signal})\n${stderr}`));
      }
    });
  });
}

function waitForExit(
  child: ReturnType<typeof spawn>,
  timeoutMs: number,
): Promise<{ code: number | null; signal: NodeJS.Signals | null }> {
  return new Promise((resolve, reject) => {
    if (child.exitCode !== null || child.signalCode !== null) {
      resolve({ code: child.exitCode, signal: child.signalCode });
      return;
    }
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`child did not exit within ${timeoutMs}ms (hang)`));
    }, timeoutMs);
    child.on("exit", (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal });
    });
  });
}

function writeRunningMeta(opts: { dataRoot: string; projectId: string; runId: string }): void {
  const runsDir = path.join(opts.dataRoot, opts.projectId, "runs");
  fs.mkdirSync(runsDir, { recursive: true });
  fs.writeFileSync(
    path.join(runsDir, `${opts.runId}.json`),
    JSON.stringify({
      runId: opts.runId,
      projectId: opts.projectId,
      rootPath: "/tmp",
      createdAt: new Date().toISOString(),
      type: "process",
      phase: "running",
      stats: {},
    }),
  );
}

const dataRoots: string[] = [];

function makeDataRoot(): string {
  const dataRoot = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-shutdown-"));
  dataRoots.push(dataRoot);
  return dataRoot;
}

afterEach(async () => {
  try {
    for (const child of children.splice(0)) {
      if (child.pid === undefined || child.exitCode !== null || child.signalCode !== null) continue;
      const exited = once(child, "exit");
      child.kill("SIGKILL");
      await exited;
    }
  } finally {
    for (const dataRoot of dataRoots.splice(0)) {
      fs.rmSync(dataRoot, { recursive: true, force: true });
    }
  }
});

describe("shutdown handler exit path", { timeout: 10_000 }, () => {
  it("exits the process on SIGINT when no other handler is installed", async () => {
    // The regression this guards: attaching a SIGINT listener
    // suppresses Node's default termination. If the listener doesn't
    // call process.exit, the process hangs after Ctrl+C.
    const dataRoot = makeDataRoot();
    const projectId = "test-proj";
    const runId = "20260101000000-aaaaaaaaaaaaaaaa";
    writeRunningMeta({ dataRoot, projectId, runId });

    const { child, ready } = await spawnShutdownChild({ dataRoot, projectId, runId });
    await ready;
    sendSignal(child, "SIGINT");
    const { code } = await waitForExit(child, 5000);
    expect(code).toBe(130);

    // And the run should have been flipped to error by the handler.
    const meta = JSON.parse(
      fs.readFileSync(path.join(dataRoot, projectId, "runs", `${runId}.json`), "utf-8"),
    );
    expect(meta.phase).toBe("error");
  });

  it("exits the process on SIGTERM when no other handler is installed", async () => {
    const dataRoot = makeDataRoot();
    const projectId = "test-proj";
    const runId = "20260101000000-bbbbbbbbbbbbbbbb";
    writeRunningMeta({ dataRoot, projectId, runId });

    const { child, ready } = await spawnShutdownChild({ dataRoot, projectId, runId });
    await ready;
    sendSignal(child, "SIGTERM");
    const { code } = await waitForExit(child, 5000);
    expect(code).toBe(143);
  });

  it.each([
    { blocksUntilReleased: false, when: "idle" },
    { blocksUntilReleased: true, when: "busy" },
  ])("defers exit when another SIGINT listener is installed and the child is $when", async ({
    blocksUntilReleased,
  }) => {
    // When another handler is registered (the sandbox shutdown handler
    // in the real CLI), our handler must NOT exit — that handler needs
    // async cleanup time and will exit itself. We simulate the
    // co-listener with a dummy that exits with a sentinel code so the
    // test can tell whose exit path fired.
    const dataRoot = makeDataRoot();
    const projectId = "test-proj";
    const runId = "20260101000000-cccccccccccccccc";
    writeRunningMeta({ dataRoot, projectId, runId });
    const releaseFile = path.join(dataRoot, "release");

    const script = `
      import fs from "node:fs";
      import { registerActiveRun } from ${JSON.stringify(REGISTER_HOOK)};
      registerActiveRun(${JSON.stringify(projectId)}, ${JSON.stringify(runId)});
      // Install a co-listener that takes ownership of exit, like the
      // sandbox shutdown handler does in production.
      process.on("SIGINT", () => {
        // Give the core handler a chance to run first, then exit
        // with a sentinel code that proves WE owned the exit path.
        setTimeout(() => process.exit(42), 50);
      });
      process.stdout.write("READY\\n");
      ${blocksUntilReleased ? blockUntilReleased(releaseFile) : ""}
      setInterval(() => {}, 1000);
    `;
    const child = spawnTsx(script, dataRoot);
    await waitForReady(child);
    sendSignal(child, "SIGINT");
    const [{ code }] = await Promise.all([
      waitForExit(child, 5000),
      blocksUntilReleased &&
        sleep(OUTLAST_TSX_CLI_SIGNAL_RELAY_MS).then(() => fs.writeFileSync(releaseFile, "")),
    ]);
    // Sentinel proves the OTHER listener exited the process, not ours.
    expect(code).toBe(42);

    // And the run was still flipped to error by the core handler.
    const meta = JSON.parse(
      fs.readFileSync(path.join(dataRoot, projectId, "runs", `${runId}.json`), "utf-8"),
    );
    expect(meta.phase).toBe("error");
  });
});
