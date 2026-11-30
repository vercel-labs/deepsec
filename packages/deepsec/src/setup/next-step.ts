import { spawn, spawnSync } from "node:child_process";
import path from "node:path";
import { loadAllFileRecords } from "@deepsec/core";
import { BOLD, CYAN, DIM, GREEN, RESET, YELLOW } from "../formatters.js";
import { relativeDisplayPath, shellPath } from "./reporter.js";

export type SetupNextStep = "revalidate" | "fix" | "exit";

export interface SetupNextStepOption {
  step: SetupNextStep;
  label: string;
  detail: string;
  recommended?: boolean;
}

// Captured at import, before cli.ts loads .env files and setup rewrites model
// credentials, so a follow-up command starts from the environment a typed one would.
const launchEnv = { ...process.env };

export function setupNextStepOptions(findingCount: number): SetupNextStepOption[] {
  if (findingCount === 0) {
    return [
      {
        step: "exit",
        label: "Exit",
        detail: "Nothing to revalidate or fix. Prints where setup wrote its files.",
      },
    ];
  }
  return [
    {
      step: "revalidate",
      label: "Revalidate the findings",
      recommended: true,
      detail:
        "These findings come from one investigation pass, so expect false positives. Revalidation re-reads the code behind each one, tries to describe a concrete attack, and records a verdict. It costs about as much as the investigation.",
    },
    {
      step: "fix",
      label: "Fix them with your coding agent",
      detail:
        "Copies a prompt to the clipboard and prints it. Paste it into Claude Code, Cursor, Codex, or another coding agent. It tells the agent to export the findings, check each one against the code, and fix the real ones.",
    },
    {
      step: "exit",
      label: "Exit",
      detail:
        "Prints both steps as commands you can run later. The findings stay in the workspace.",
    },
  ];
}

function exportCommand(out: string, projectId: string, revalidated: boolean): string {
  return [
    "pnpm deepsec export",
    `--project-id ${projectId}`,
    ...(revalidated ? ["--only-true-positive"] : []),
    `--format md-dir --out ${shellPath(out)}`,
  ].join(" ");
}

export function buildFixPrompt(options: {
  workspaceDir: string;
  findingsDir: string;
  projectId: string;
  revalidated: boolean;
}): string[] {
  const { revalidated } = options;
  const command = exportCommand(
    relativeDisplayPath(options.findingsDir, options.workspaceDir),
    options.projectId,
    revalidated,
  );
  return [
    ...(revalidated
      ? [
          "deepsec scanned this repository for security vulnerabilities, and a",
          "second AI review confirmed the findings you are about to export.",
        ]
      : [
          "deepsec scanned this repository for security vulnerabilities. Its",
          "findings have not been revalidated, so expect false positives.",
        ]),
    "",
    `1. Write one Markdown file per ${revalidated ? "confirmed finding" : "finding"} into`,
    `   ${options.findingsDir}:`,
    "",
    `   (cd ${shellPath(options.workspaceDir)} && ${command})`,
    "",
    "2. Work through the files one severity directory at a time,",
    "   starting with CRITICAL and HIGH. Read the code each finding points",
    revalidated
      ? "   to and check that the issue is still present before you change"
      : "   to and decide whether the issue is real before you change",
    "   anything.",
    `3. Fix each ${revalidated ? "finding" : "real finding"} with the smallest change that closes it.`,
    "   Add a regression test where the surrounding code has tests.",
    "4. Keep the exported findings out of version control.",
    "",
    ...(revalidated
      ? [
          "When you finish, list what you fixed, what you skipped and why, and",
          "what needs my decision.",
        ]
      : [
          "When you finish, list what you fixed, what you judged a false",
          "positive and why, and what needs my decision.",
        ]),
  ];
}

type ClipboardRunner = (
  command: string,
  args: string[],
  options: { input: string; stdio: ["pipe", "ignore", "ignore"]; timeout: number },
) => { status: number | null };

const CLIPBOARD_COMMANDS: Partial<Record<NodeJS.Platform, string[][]>> = {
  darwin: [["pbcopy"]],
  win32: [["clip"]],
  linux: [["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]],
};

export function copyToClipboard(
  text: string,
  platform: NodeJS.Platform = process.platform,
  run: ClipboardRunner = spawnSync,
): boolean {
  for (const [command, ...args] of CLIPBOARD_COMMANDS[platform] ?? []) {
    const result = run(command, args, {
      input: text,
      stdio: ["pipe", "ignore", "ignore"],
      timeout: 3_000,
    });
    if (result.status === 0) return true;
  }
  return false;
}

function runWorkspaceCommand(workspaceDir: string, args: string[]): Promise<number> {
  const cli = path.join(workspaceDir, "node_modules", "deepsec", "dist", "cli.mjs");
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], {
      cwd: workspaceDir,
      env: launchEnv,
      stdio: "inherit",
    });
    // Keeps this process alive until the child has recorded its interrupted run.
    const forward = (signal: NodeJS.Signals) => child.kill(signal);
    const settle = () => {
      process.off("SIGINT", forward);
      process.off("SIGTERM", forward);
    };
    process.on("SIGINT", forward);
    process.on("SIGTERM", forward);
    child.once("error", (error) => {
      settle();
      reject(error);
    });
    child.once("close", (code, signal) => {
      settle();
      resolve(code ?? (signal === "SIGINT" ? 130 : 1));
    });
  });
}

function countVerdicts(
  workspaceDir: string,
  projectId: string,
): { confirmed: number; uncertain: number } {
  const cwd = process.cwd();
  // Records resolve against the working directory, as they do for every command.
  process.chdir(workspaceDir);
  try {
    const verdicts = loadAllFileRecords(projectId).flatMap((record) =>
      record.findings.map((finding) => finding.revalidation?.verdict),
    );
    return {
      confirmed: verdicts.filter((verdict) => verdict === "true-positive").length,
      uncertain: verdicts.filter((verdict) => verdict === "uncertain").length,
    };
  } finally {
    process.chdir(cwd);
  }
}

function printFixPrompt(heading: string, prompt: string[], copy?: (text: string) => boolean): void {
  const copied = copy?.(`${prompt.join("\n")}\n`) ?? false;
  console.log(`\n${BOLD}${heading}${RESET}`);
  console.log(
    copied
      ? `${YELLOW}Copied to the clipboard. Paste it into your coding agent:${RESET}\n`
      : `${YELLOW}Paste this into your coding agent${RESET} ${DIM}(Claude Code, Cursor, Codex, OpenCode, Pi, etc.):${RESET}\n`,
  );
  for (const line of prompt) console.log(`    ${CYAN}${line}${RESET}`);
}

export async function runSetupNextStep(
  step: SetupNextStep | undefined,
  options: {
    workspaceDir: string;
    projectId: string;
    runCommand?: (workspaceDir: string, args: string[]) => Promise<number>;
    copyToClipboard?: (text: string) => boolean;
  },
): Promise<void> {
  if (step !== "revalidate" && step !== "fix") return;
  const { workspaceDir, projectId } = options;
  const cwd = process.cwd();
  const workspace = relativeDisplayPath(workspaceDir, cwd);
  const findingsDir = path.resolve(cwd, "findings");
  const fromWorkspace = (command: string) =>
    workspace === "." ? command : `cd ${shellPath(workspace)} && ${command}`;

  if (step === "fix") {
    printFixPrompt(
      "Fix the findings with your coding agent",
      buildFixPrompt({ workspaceDir, findingsDir, projectId, revalidated: false }),
      options.copyToClipboard ?? copyToClipboard,
    );
    return;
  }

  const revalidate = fromWorkspace(`pnpm deepsec revalidate --project-id ${projectId}`);
  console.log(`\n${BOLD}Revalidating the findings${RESET}`);
  console.log(`${DIM}Same as: ${revalidate}${RESET}\n`);
  const status = await (options.runCommand ?? runWorkspaceCommand)(workspaceDir, [
    "revalidate",
    "--project-id",
    projectId,
  ]);
  if (status !== 0) {
    process.exitCode = status;
    console.log(
      `\n${YELLOW}Revalidation stopped before it finished.${RESET} Run it again to continue where it left off:`,
    );
    console.log(`  ${CYAN}${revalidate}${RESET}`);
    return;
  }

  const { confirmed, uncertain } = countVerdicts(workspaceDir, projectId);
  if (confirmed === 0) {
    console.log(`\n${GREEN}✓${RESET} Revalidation confirmed no true positives.`);
    if (uncertain > 0) {
      const out = relativeDisplayPath(findingsDir, workspaceDir);
      console.log(
        `${DIM}${uncertain} ${uncertain === 1 ? "finding is" : "findings are"} marked uncertain. Export ${uncertain === 1 ? "it" : "them"} to review by hand:${RESET}`,
      );
      console.log(`  ${CYAN}${fromWorkspace(exportCommand(out, projectId, false))}${RESET}`);
    }
    return;
  }
  printFixPrompt(
    `Next: fix the ${confirmed} confirmed ${confirmed === 1 ? "finding" : "findings"}`,
    buildFixPrompt({ workspaceDir, findingsDir, projectId, revalidated: true }),
  );
}
