import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach } from "vitest";

interface FakeLauncher {
  sh: string;
  cmd: string;
}

export function useFakeBin() {
  const state: { dir: string; originalPath: string | undefined } = {
    dir: "",
    originalPath: undefined,
  };

  beforeEach(() => {
    state.dir = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-fake-bin-"));
    state.originalPath = process.env.PATH;
    process.env.PATH = `${state.dir}${path.delimiter}${state.originalPath ?? ""}`;
  });

  afterEach(() => {
    if (state.originalPath === undefined) delete process.env.PATH;
    else process.env.PATH = state.originalPath;
    fs.rmSync(state.dir, { recursive: true, force: true });
  });

  return {
    file: (name: string) => path.join(state.dir, name),
    add(name: string, launcher: FakeLauncher) {
      fs.writeFileSync(path.join(state.dir, name), launcher.sh, { mode: 0o755 });
      fs.writeFileSync(path.join(state.dir, `${name}.cmd`), launcher.cmd);
    },
  };
}

export function nodeLauncher(script: string): FakeLauncher {
  if (/['"%]/.test(script)) throw new Error("nodeLauncher scripts can't contain quotes or %");
  const node = `"${process.execPath}"`;
  return {
    sh: `#!/bin/sh\nexec ${node} -e '${script}' -- "$@"\n`,
    cmd: `@${node} -e "${script}" -- %*\r\n`,
  };
}

export function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

export async function waitFor(check: () => boolean, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (check()) return true;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  return check();
}
