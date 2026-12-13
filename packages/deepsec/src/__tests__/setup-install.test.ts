import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  commandExists,
  ensureWorkspaceInstall,
  reconcilePnpmWorkspace,
  selectPackageManager,
} from "../setup/install.js";
import { isRunning, nodeLauncher, useFakeBin, waitFor } from "./fake-bin.js";

describe("setup package-manager selection", () => {
  it("falls back to npm when a preferred pnpm is unavailable", async () => {
    const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-install-"));
    fs.writeFileSync(
      path.join(workspace, "package.json"),
      JSON.stringify({ packageManager: "pnpm@9.15.4" }),
    );
    expect(await selectPackageManager(workspace, undefined, async (name) => name === "npm")).toBe(
      "npm",
    );
  });

  describe("with a fake npm launcher on PATH", () => {
    const bin = useFakeBin();

    it.each([
      { exitCode: 0, outcome: "finds", version: "succeeds" },
      { exitCode: 1, outcome: "rejects", version: "fails" },
    ])("$outcome npm when its --version $version", async ({ exitCode }) => {
      const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-install-"));
      const ran = bin.file("ran");
      bin.add("npm", {
        sh: `#!/bin/sh\n: > "${ran}"\nexit ${exitCode}\n`,
        cmd: `@type nul > "${ran}"\r\n@exit /b ${exitCode}\r\n`,
      });
      try {
        const selected = selectPackageManager(workspace, "npm");
        if (exitCode === 0) expect(await selected).toBe("npm");
        else
          await expect(selected).rejects.toThrow(
            "Requested package manager npm is not available on PATH",
          );
        expect(fs.existsSync(ran)).toBe(true);
      } finally {
        fs.rmSync(workspace, { recursive: true, force: true });
      }
    });

    it("treats an npm whose --version hangs as unavailable and stops it", async () => {
      const pidFile = bin.file("pid");
      bin.add(
        "npm",
        nodeLauncher(
          "require(`fs`).writeFileSync(process.env.DEEPSEC_PID_FILE, String(process.pid)); setInterval(() => {}, 1000)",
        ),
      );
      process.env.DEEPSEC_PID_FILE = pidFile;
      const readPid = () => (fs.existsSync(pidFile) ? Number(fs.readFileSync(pidFile, "utf8")) : 0);
      try {
        expect(await commandExists("npm", 8_000)).toBe(false);
        expect(readPid()).toBeGreaterThan(0);
        expect(await waitFor(() => !isRunning(readPid()), 10_000)).toBe(true);
      } finally {
        delete process.env.DEEPSEC_PID_FILE;
        if (readPid() > 0 && isRunning(readPid())) process.kill(readPid());
      }
    }, 30_000);

    it("runs the install through the pnpm launcher on PATH", async () => {
      const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-install-"));
      const log = bin.file("install-args");
      bin.add(
        "pnpm",
        nodeLauncher(
          "const args = process.argv.slice(1); if (args[0] === `install`) { require(`fs`).writeFileSync(process.env.DEEPSEC_FAKE_PNPM_LOG, args.join(` `)); process.exit(1); }",
        ),
      );
      process.env.DEEPSEC_FAKE_PNPM_LOG = log;
      try {
        await expect(
          ensureWorkspaceInstall({ workspaceDir: workspace, packageManager: "pnpm" }),
        ).rejects.toThrow("pnpm install failed with exit 1");
        expect(fs.readFileSync(log, "utf8")).toBe("install");
      } finally {
        delete process.env.DEEPSEC_FAKE_PNPM_LOG;
        fs.rmSync(workspace, { recursive: true, force: true });
      }
    });
  });

  it("reports an unavailable explicitly selected package manager", async () => {
    const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-install-"));
    await expect(selectPackageManager(workspace, "pnpm", async () => false)).rejects.toThrow(
      "Requested package manager pnpm is not available on PATH",
    );
  });
});

describe("pnpm workspace reconciliation", () => {
  it("disables strict dependency builds in an existing workspace", () => {
    const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-install-"));
    const file = path.join(workspace, "pnpm-workspace.yaml");
    fs.writeFileSync(file, "packages: []\nallowBuilds:\n  protobufjs: set this to true or false");
    reconcilePnpmWorkspace(workspace);
    reconcilePnpmWorkspace(workspace);
    expect(fs.readFileSync(file, "utf8")).toBe(
      "packages: []\nallowBuilds:\n  protobufjs: set this to true or false\nstrictDepBuilds: false\n",
    );
  });

  it("keeps an explicit strictDepBuilds setting", () => {
    const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-install-"));
    const file = path.join(workspace, "pnpm-workspace.yaml");
    fs.writeFileSync(file, "packages: []\nstrictDepBuilds: true\n");
    reconcilePnpmWorkspace(workspace);
    expect(fs.readFileSync(file, "utf8")).toBe("packages: []\nstrictDepBuilds: true\n");
  });
});
