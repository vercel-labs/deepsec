import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  buildFixPrompt,
  copyToClipboard,
  runSetupNextStep,
  setupNextStepOptions,
} from "../setup/next-step.js";

const originalCwd = process.cwd();

afterEach(() => {
  vi.restoreAllMocks();
  process.chdir(originalCwd);
  process.exitCode = undefined;
});

function captureOutput(): () => string {
  const log = vi.spyOn(console, "log").mockImplementation(() => undefined);
  return () => log.mock.calls.flat().join("\n");
}

/** A repository with a `.deepsec` workspace whose one file holds a finding per verdict. */
function workspaceWithVerdicts(verdicts: string[]): string {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-next-step-")));
  const workspaceDir = path.join(root, ".deepsec");
  const recordDir = path.join(workspaceDir, "data", "app", "files", "src");
  fs.mkdirSync(recordDir, { recursive: true });
  fs.writeFileSync(
    path.join(recordDir, "app.ts.json"),
    JSON.stringify({
      filePath: "src/app.ts",
      projectId: "app",
      candidates: [],
      lastScannedAt: "2026-08-03T12:00:00.000Z",
      lastScannedRunId: "scan-1",
      fileHash: "abc",
      findings: verdicts.map((verdict, index) => ({
        severity: "HIGH",
        vulnSlug: "auth-bypass",
        title: `Finding ${index + 1}`,
        description: "Missing authorization check",
        lineNumbers: [1],
        recommendation: "Check the session",
        confidence: "high",
        producedByRunId: "run-1",
        revalidation: {
          verdict,
          reasoning: "Reviewed",
          revalidatedAt: "2026-08-03T13:00:00.000Z",
          runId: "revalidate-1",
          model: "gpt-5.6-sol",
        },
      })),
      analysisHistory: [],
      status: "analyzed",
    }),
  );
  process.chdir(root);
  return workspaceDir;
}

describe("setup next step", () => {
  it("recommends revalidation first when the run produced findings", () => {
    const options = setupNextStepOptions(3);

    expect(options.map((option) => option.step)).toEqual(["revalidate", "fix", "exit"]);
    expect(options.filter((option) => option.recommended).map((option) => option.step)).toEqual([
      "revalidate",
    ]);
    expect(options[0]?.detail).toContain("expect false positives");
  });

  it("offers only an exit when there is nothing to revalidate or fix", () => {
    expect(setupNextStepOptions(0).map((option) => option.step)).toEqual(["exit"]);
  });

  it("writes a prompt that exports every finding and asks the agent to judge each one", () => {
    const prompt = buildFixPrompt({
      workspaceDir: "/repo/.deepsec",
      findingsDir: "/repo/findings",
      projectId: "app",
      revalidated: false,
    }).join("\n");

    expect(prompt).toContain("have not been revalidated, so expect false positives");
    expect(prompt).toContain("/repo/findings:");
    expect(prompt).toContain(
      "(cd /repo/.deepsec && pnpm deepsec export --project-id app --format md-dir --out ../findings)",
    );
    expect(prompt).toContain("decide whether the issue is real");
    expect(prompt).toContain("Fix each real finding");
  });

  it("limits the prompt to confirmed findings after revalidation", () => {
    const prompt = buildFixPrompt({
      workspaceDir: "/repo/.deepsec",
      findingsDir: "/repo/findings",
      projectId: "app",
      revalidated: true,
    }).join("\n");

    expect(prompt).toContain("second AI review confirmed the findings");
    expect(prompt).toContain(
      "pnpm deepsec export --project-id app --only-true-positive --format md-dir --out ../findings",
    );
    expect(prompt).not.toContain("false positive");
  });

  it("quotes workspace paths that a shell would split", () => {
    const prompt = buildFixPrompt({
      workspaceDir: "/my repo/.deepsec",
      findingsDir: "/my repo/findings",
      projectId: "app",
      revalidated: false,
    }).join("\n");

    expect(prompt).toContain("(cd '/my repo/.deepsec' && pnpm deepsec export");
  });

  it("copies with the first clipboard command that succeeds", () => {
    const run = vi.fn((command: string, _args: string[], _options: { input: string }) => ({
      status: command === "xclip" ? 0 : 1,
    }));

    expect(copyToClipboard("prompt", "linux", run)).toBe(true);
    expect(run.mock.calls.map(([command, args]) => [command, ...args])).toEqual([
      ["wl-copy"],
      ["xclip", "-selection", "clipboard"],
    ]);
    expect(run.mock.calls[0]?.[2]).toMatchObject({ input: "prompt" });
  });

  it("reports a failed copy when no clipboard command works", () => {
    const missing = vi.fn(() => ({ status: null }));

    expect(copyToClipboard("prompt", "darwin", missing)).toBe(false);
    expect(copyToClipboard("prompt", "freebsd", missing)).toBe(false);
    expect(missing).toHaveBeenCalledOnce();
  });

  it.each(["exit", undefined] as const)("does nothing for %s", async (step) => {
    const output = captureOutput();
    const runCommand = vi.fn();
    const copy = vi.fn();

    await runSetupNextStep(step, {
      workspaceDir: "/repo/.deepsec",
      projectId: "app",
      runCommand,
      copyToClipboard: copy,
    });

    expect(output()).toBe("");
    expect(runCommand).not.toHaveBeenCalled();
    expect(copy).not.toHaveBeenCalled();
  });

  it("copies and prints the fix prompt", async () => {
    const output = captureOutput();
    vi.spyOn(process, "cwd").mockReturnValue("/repo");
    const runCommand = vi.fn();
    const copy = vi.fn((_text: string) => true);

    await runSetupNextStep("fix", {
      workspaceDir: "/repo/.deepsec",
      projectId: "app",
      runCommand,
      copyToClipboard: copy,
    });

    const copied = copy.mock.calls[0]?.[0];
    expect(copied).toContain("(cd /repo/.deepsec && pnpm deepsec export --project-id app");
    expect(copied).not.toContain("\x1b[");
    expect(output()).toContain("Copied to the clipboard");
    expect(output()).toContain("pnpm deepsec export --project-id app");
    expect(runCommand).not.toHaveBeenCalled();
  });

  it("still prints the fix prompt when the clipboard is unavailable", async () => {
    const output = captureOutput();
    vi.spyOn(process, "cwd").mockReturnValue("/repo");

    await runSetupNextStep("fix", {
      workspaceDir: "/repo/.deepsec",
      projectId: "app",
      copyToClipboard: () => false,
    });

    expect(output()).not.toContain("Copied to the clipboard");
    expect(output()).toContain("Paste this into your coding agent");
    expect(output()).toContain("pnpm deepsec export --project-id app");
  });

  it("revalidates in the workspace, then prints a prompt for the confirmed findings", async () => {
    const workspaceDir = workspaceWithVerdicts(["true-positive", "false-positive", "uncertain"]);
    const repository = process.cwd();
    const output = captureOutput();
    const runCommand = vi.fn(async () => 0);
    const copy = vi.fn(() => true);

    await runSetupNextStep("revalidate", {
      workspaceDir,
      projectId: "app",
      runCommand,
      copyToClipboard: copy,
    });

    expect(runCommand).toHaveBeenCalledWith(workspaceDir, ["revalidate", "--project-id", "app"]);
    expect(output()).toContain("Same as: cd .deepsec && pnpm deepsec revalidate --project-id app");
    expect(output()).toContain("Next: fix the 1 confirmed finding");
    expect(output()).toContain(
      "pnpm deepsec export --project-id app --only-true-positive --format md-dir --out ../findings",
    );
    expect(copy).not.toHaveBeenCalled();
    expect(process.cwd()).toBe(repository);
    expect(process.exitCode).toBeUndefined();
  });

  it("points at uncertain findings when revalidation confirms none", async () => {
    const workspaceDir = workspaceWithVerdicts(["false-positive", "uncertain"]);
    const output = captureOutput();

    await runSetupNextStep("revalidate", {
      workspaceDir,
      projectId: "app",
      runCommand: async () => 0,
    });

    expect(output()).toContain("Revalidation confirmed no true positives");
    expect(output()).toContain("1 finding is marked uncertain");
    expect(output()).toContain(
      "cd .deepsec && pnpm deepsec export --project-id app --format md-dir --out ../findings",
    );
    expect(output()).not.toContain("Next: fix");
  });

  it("stops after a clean revalidation with nothing left to review", async () => {
    const workspaceDir = workspaceWithVerdicts(["false-positive", "fixed"]);
    const output = captureOutput();

    await runSetupNextStep("revalidate", {
      workspaceDir,
      projectId: "app",
      runCommand: async () => 0,
    });

    expect(output()).toContain("Revalidation confirmed no true positives");
    expect(output()).not.toContain("pnpm deepsec export");
  });

  it("keeps the exit code of an interrupted revalidation and says how to resume", async () => {
    const workspaceDir = workspaceWithVerdicts(["true-positive"]);
    const output = captureOutput();

    await runSetupNextStep("revalidate", {
      workspaceDir,
      projectId: "app",
      runCommand: async () => 130,
    });

    expect(process.exitCode).toBe(130);
    expect(output()).toContain("Revalidation stopped before it finished");
    expect(output()).toContain("cd .deepsec && pnpm deepsec revalidate --project-id app");
    expect(output()).not.toContain("Next: fix");
  });
});
