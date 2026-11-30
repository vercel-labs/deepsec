import { afterEach, describe, expect, it, vi } from "vitest";
import { buildFixPrompt, runSetupNextStep, setupNextSteps } from "../setup/next-step.js";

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
});
