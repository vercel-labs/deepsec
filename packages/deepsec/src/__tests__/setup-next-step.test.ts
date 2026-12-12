import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { acquireSetupLock } from "../setup/lock.js";
import {
  buildFixPrompt,
  commandExitCode,
  runSetupNextStep,
  setupNextSteps,
} from "../setup/next-step.js";
import { SetupProtocolError } from "../setup/protocol.js";

afterEach(() => {
  vi.restoreAllMocks();
  process.exitCode = undefined;
});

function run(step: "revalidate" | "fix" | "exit" | undefined, status = 0) {
  const log = vi.spyOn(console, "log").mockImplementation(() => undefined);
  vi.spyOn(process, "cwd").mockReturnValue("/repo");
  const runCommand = vi.fn((_workspaceDir: string, _args: string[]) => status);
  runSetupNextStep(step, { workspaceDir: "/repo/.deepsec", projectId: "app", runCommand });
  return { output: log.mock.calls.flat().join("\n"), runCommand };
}

function workspaceWithCli(source: string): string {
  vi.spyOn(console, "log").mockImplementation(() => undefined);
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "deepsec-next-step-"));
  const dist = path.join(workspace, "node_modules", "deepsec", "dist");
  fs.mkdirSync(dist, { recursive: true });
  fs.writeFileSync(path.join(dist, "cli.mjs"), source);
  return workspace;
}

describe("setup next step", () => {
  it("offers revalidation first and says why", () => {
    expect(setupNextSteps.map((option) => option.step)).toEqual(["revalidate", "fix", "exit"]);
    expect(setupNextSteps[0]?.label).toContain("(recommended)");
    expect(setupNextSteps[0]?.detail).toContain("expect false positives");
  });

  it("writes a prompt that exports the findings and asks the agent to judge each one", () => {
    const prompt = buildFixPrompt({
      workspaceDir: "/my repo/.deepsec",
      findingsDir: "/my repo/findings",
      projectId: "app",
    }).join("\n");

    expect(prompt).toContain("/my repo/findings:");
    expect(prompt).toContain(
      "(cd '/my repo/.deepsec' && pnpm deepsec export --project-id app --format md-dir --out ../findings)",
    );
    expect(prompt).toContain("decide whether the issue is real");
  });

  it.each(["exit", undefined] as const)("does nothing for %s", (step) => {
    const { output, runCommand } = run(step);

    expect(output).toBe("");
    expect(runCommand).not.toHaveBeenCalled();
  });

  it("prints the fix prompt without running a command", () => {
    const { output, runCommand } = run("fix");

    expect(output).toContain("Fix the findings with your coding agent");
    expect(output).toContain("(cd /repo/.deepsec && pnpm deepsec export --project-id app");
    expect(runCommand).not.toHaveBeenCalled();
  });

  it("revalidates in the workspace, then prints the fix prompt", () => {
    const { output, runCommand } = run("revalidate");

    expect(runCommand).toHaveBeenCalledWith("/repo/.deepsec", [
      "revalidate",
      "--project-id",
      "app",
    ]);
    expect(output).toContain("Same as: cd .deepsec && pnpm deepsec revalidate --project-id app");
    expect(output).toContain("Next: fix the findings with your coding agent");
    expect(output).toContain("pnpm deepsec export --project-id app");
    expect(process.exitCode).toBeUndefined();
  });

  it("keeps the exit code of an interrupted revalidation and says how to resume", () => {
    const { output } = run("revalidate", 130);

    expect(process.exitCode).toBe(130);
    expect(output).toContain("Revalidation stopped before it finished");
    expect(output).toContain("cd .deepsec && pnpm deepsec revalidate --project-id app");
    expect(output).not.toContain("pnpm deepsec export");
  });

  it("holds the setup lock during the revalidation and keeps its exit code", () => {
    const workspace = workspaceWithCli(
      [
        'import fs from "node:fs";',
        'if (!fs.existsSync(".deepsec-setup.lock")) process.exit(3);',
        "process.exitCode = 7;",
      ].join("\n"),
    );

    runSetupNextStep("revalidate", { workspaceDir: workspace, projectId: "app" });

    expect(process.exitCode).toBe(7);
    expect(fs.existsSync(path.join(workspace, ".deepsec-setup.lock"))).toBe(false);
  });

  it.skipIf(process.platform === "win32")(
    "turns a signal that stops the revalidation into its exit code",
    () => {
      const workspace = workspaceWithCli(
        ['process.kill(process.pid, "SIGTERM");', "setTimeout(() => undefined, 10_000);"].join(
          "\n",
        ),
      );

      runSetupNextStep("revalidate", { workspaceDir: workspace, projectId: "app" });

      expect(process.exitCode).toBe(143);
    },
  );

  it("turns the signal that stopped a command into the conventional exit code", () => {
    expect(commandExitCode({ status: null, signal: "SIGTERM" })).toBe(143);
    expect(commandExitCode({ status: null, signal: "SIGINT" })).toBe(130);
    expect(commandExitCode({ status: 0, signal: null })).toBe(0);
    expect(commandExitCode({ status: 2, signal: null })).toBe(2);
    expect(commandExitCode({ status: null, signal: null })).toBe(1);
  });

  it("falls back to exit code 1 for a signal this platform doesn't number", () => {
    const unnumbered = (["SIGBREAK", "SIGUSR1"] as const).find(
      (signal) => os.constants.signals[signal] === undefined,
    );
    expect(unnumbered).toBeDefined();
    expect(commandExitCode({ status: null, signal: unnumbered ?? null })).toBe(1);
  });

  it("doesn't revalidate while another setup holds the workspace", () => {
    const workspace = workspaceWithCli("process.exit(0);");
    const release = acquireSetupLock(workspace);

    expect(() =>
      runSetupNextStep("revalidate", { workspaceDir: workspace, projectId: "app" }),
    ).toThrow(SetupProtocolError);
    release();
  });
});
