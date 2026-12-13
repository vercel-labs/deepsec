import {
  type ChildProcess,
  type SpawnOptions,
  type SpawnSyncOptions,
  spawnSync,
} from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import crossSpawn from "cross-spawn";

const WINDOWS_LAUNCHER_EXTENSIONS = [".exe", ".cmd"];
const CMD_UNSAFE_ARGUMENT = /["\r\n]|\\\\$|%[^%]*:/;
const DRIVE_OR_UNC_FOLDER = /^(?:[A-Za-z]:[\\/]|\\\\[^\\/?.])/;
const PATH_SEPARATOR_IN_NAME = /[\\/:]/;

interface CommandHost {
  platform: NodeJS.Platform;
  env: NodeJS.ProcessEnv;
  exists: (file: string) => boolean;
}

const currentHost: CommandHost = {
  platform: process.platform,
  env: process.env,
  exists: (file) => fs.statSync(file, { throwIfNoEntry: false })?.isFile() ?? false,
};

function searchPath(env: NodeJS.ProcessEnv): string {
  const key = Object.keys(env)
    .sort()
    .find((name) => name.toUpperCase() === "PATH");
  return key ? (env[key] ?? "") : "";
}

export function resolveCommand(name: string, host: CommandHost = currentHost): string | undefined {
  if (host.platform !== "win32") return name;
  if (!name || PATH_SEPARATOR_IN_NAME.test(name)) return undefined;
  for (const entry of searchPath(host.env).split(";")) {
    const folder = entry.trim().replace(/^"(.*)"$/, "$1");
    if (!DRIVE_OR_UNC_FOLDER.test(folder)) continue;
    for (const extension of WINDOWS_LAUNCHER_EXTENSIONS) {
      const candidate = path.win32.join(folder, `${name}${extension}`);
      if (host.exists(candidate)) return candidate;
    }
  }
  return undefined;
}

function hostFor(env: NodeJS.ProcessEnv | undefined): CommandHost {
  return { ...currentHost, env: env ?? process.env };
}

export function assertArgumentsReachCommand(
  args: readonly string[],
  platform: NodeJS.Platform = process.platform,
): void {
  if (platform !== "win32") return;
  const unsafe = args.find((arg) => CMD_UNSAFE_ARGUMENT.test(arg));
  if (unsafe !== undefined) {
    throw new Error(
      `Can't pass ${JSON.stringify(unsafe)} to a Windows command: quotes, line breaks, trailing double backslashes and %VAR:...% expansions don't survive cmd.exe`,
    );
  }
}

function assertCmdShellIsAbsolute(command: string): void {
  if (process.platform !== "win32" || !command.toLowerCase().endsWith(".cmd")) return;
  if (!DRIVE_OR_UNC_FOLDER.test(process.env.ComSpec ?? "")) {
    throw new Error(`Can't run ${command}: ComSpec must be the absolute path of cmd.exe`);
  }
}

function commandEnv(env: NodeJS.ProcessEnv | undefined): NodeJS.ProcessEnv {
  const base = env ?? process.env;
  return process.platform === "win32" ? { ...base, NoDefaultCurrentDirectoryInExePath: "1" } : base;
}

function checkedCommand(name: string, args: string[], env: NodeJS.ProcessEnv | undefined) {
  const command = resolveCommand(name, hostFor(env));
  if (command === undefined) return undefined;
  assertArgumentsReachCommand(args);
  assertCmdShellIsAbsolute(command);
  return command;
}

export function spawnCommand(
  name: string,
  args: string[],
  options: Omit<SpawnOptions, "shell">,
): ChildProcess {
  const command = checkedCommand(name, args, options.env);
  if (command === undefined) throw new Error(`${name} was not found on PATH`);
  return crossSpawn(command, args, { ...options, env: commandEnv(options.env) });
}

export function spawnCommandSync(
  name: string,
  args: string[],
  options: Omit<SpawnSyncOptions, "shell">,
): ReturnType<typeof crossSpawn.sync> | undefined {
  const command = checkedCommand(name, args, options.env);
  if (command === undefined) return undefined;
  return crossSpawn.sync(command, args, { ...options, env: commandEnv(options.env) });
}

export function stopCommand(child: ChildProcess): void {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const systemRoot = process.env.SystemRoot ?? "";
  if (
    process.platform === "win32" &&
    child.pid !== undefined &&
    DRIVE_OR_UNC_FOLDER.test(systemRoot)
  ) {
    const taskkill = path.win32.join(systemRoot, "System32", "taskkill.exe");
    const result = spawnSync(taskkill, ["/pid", String(child.pid), "/T", "/F"], {
      stdio: "ignore",
    });
    if (result.status === 0) return;
  }
  child.kill("SIGTERM");
}
