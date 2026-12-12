import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  ensureWorkspaceInstall,
  reconcilePnpmWorkspace,
  selectPackageManager,
} from "../setup/install.js";
import { nodeLauncher, useFakeBin } from "./fake-bin.js";

describe("setup package-manager selection", () => {
  it("falls back to npm when a preferred pnpm is unavailable", () => {
    const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-install-"));
    fs.writeFileSync(
      path.join(workspace, "package.json"),
      JSON.stringify({ packageManager: "pnpm@9.15.4" }),
    );
    expect(selectPackageManager(workspace, undefined, (name) => name === "npm")).toBe("npm");
  });

  describe("with a fake npm launcher on PATH", () => {
    const bin = useFakeBin();

    it.each([
      { exitCode: 0, outcome: "finds", version: "succeeds" },
      { exitCode: 1, outcome: "rejects", version: "fails" },
    ])("$outcome npm when its --version $version", ({ exitCode }) => {
      const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-install-"));
      const ran = bin.file("ran");
      bin.add("npm", {
        sh: `#!/bin/sh\n: > "${ran}"\nexit ${exitCode}\n`,
        cmd: `@type nul > "${ran}"\r\n@exit /b ${exitCode}\r\n`,
      });
      try {
        const select = () => selectPackageManager(workspace, "npm");
        if (exitCode === 0) expect(select()).toBe("npm");
        else expect(select).toThrow("Requested package manager npm is not available on PATH");
        expect(fs.existsSync(ran)).toBe(true);
      } finally {
        fs.rmSync(workspace, { recursive: true, force: true });
      }
    });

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

  it("reports an unavailable explicitly selected package manager", () => {
    const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-install-"));
    expect(() => selectPackageManager(workspace, "pnpm", () => false)).toThrow(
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
