import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  assertArgumentsReachCommand,
  resolveCommand,
  spawnCommand,
  spawnCommandSync,
  stopCommand,
} from "../command.js";
import { isRunning, nodeLauncher, useFakeBin, waitFor } from "./fake-bin.js";

const onWindows = process.platform === "win32";
const REPO_ROOT = path.resolve(__dirname, "../../../..");
const tempDirs: string[] = [];

function tempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function windowsHost(env: NodeJS.ProcessEnv, files: string[]) {
  return { platform: "win32" as const, env, exists: (file: string) => files.includes(file) };
}

function sourceFiles(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return entry.name === "node_modules" ? [] : sourceFiles(full);
    return /\.(?:ts|tsx|mjs|js)$/.test(entry.name) ? [full] : [];
  });
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe("resolveCommand", () => {
  it("leaves the command name to the OS off Windows", () => {
    expect(resolveCommand("npm", { platform: "linux", env: {}, exists: () => false })).toBe("npm");
  });

  it("ignores the current directory and relative PATH entries on Windows", () => {
    const host = windowsHost(
      {
        PATH: ".;;tools;\\rooted;C:relative;\\\\.\\C:\\device;\\\\?\\C:\\long;\\\\/.\\C:\\slash;C:\\Program Files\\nodejs",
      },
      [
        "npm.cmd",
        "tools\\npm.cmd",
        "\\rooted\\npm.cmd",
        "C:relative\\npm.cmd",
        "\\\\.\\C:\\device\\npm.cmd",
        "\\\\?\\C:\\long\\npm.cmd",
        "\\C:\\slash\\npm.cmd",
        "C:\\Program Files\\nodejs\\npm.cmd",
      ],
    );
    expect(resolveCommand("npm", host)).toBe("C:\\Program Files\\nodejs\\npm.cmd");
  });

  it("accepts quoted, padded and UNC PATH entries", () => {
    const quoted = windowsHost({ PATH: ' "C:\\Program Files\\nodejs" ' }, [
      "C:\\Program Files\\nodejs\\npx.cmd",
    ]);
    expect(resolveCommand("npx", quoted)).toBe("C:\\Program Files\\nodejs\\npx.cmd");
    const unc = windowsHost({ PATH: "\\\\server\\tools" }, ["\\\\server\\tools\\pnpm.exe"]);
    expect(resolveCommand("pnpm", unc)).toBe("\\\\server\\tools\\pnpm.exe");
  });

  it("takes the first PATH folder that has the launcher, preferring .exe within a folder", () => {
    const host = windowsHost({ Path: "C:\\a;C:\\b" }, [
      "C:\\b\\pnpm.exe",
      "C:\\a\\pnpm.cmd",
      "C:\\a\\pnpm.exe",
    ]);
    expect(resolveCommand("pnpm", host)).toBe("C:\\a\\pnpm.exe");
  });

  it.each(["..\\npm", "bin/npm", "C:npm"])("refuses the name %j on Windows", (name) => {
    const host = windowsHost({ PATH: "C:\\a" }, [`C:\\a\\${name}.cmd`]);
    expect(resolveCommand(name, host)).toBeUndefined();
  });

  it("reports a launcher missing from every PATH folder", () => {
    expect(resolveCommand("npx", windowsHost({ PATH: "C:\\a" }, []))).toBeUndefined();
  });
});

describe("assertArgumentsReachCommand", () => {
  it.each([
    'name"&calc&rem',
    "line\nbreak",
    "carriage\rreturn",
    "x\\\\",
    "x\\\\\\",
    "%OS:NT=%",
    "%PATH:~0,3%",
  ])("rejects %j on Windows", (arg) => {
    expect(() => assertArgumentsReachCommand(["--yes", arg], "win32")).toThrow("Can't pass");
  });

  it("passes paths with spaces, cmd.exe metacharacters and one trailing backslash on Windows", () => {
    expect(() =>
      assertArgumentsReachCommand(["--prefix", "C:\\Users\\a b\\x&y%z!^(1)", "C:\\"], "win32"),
    ).not.toThrow();
  });

  it("passes any argument off Windows", () => {
    expect(() => assertArgumentsReachCommand(['a"b', "c\nd"], "linux")).not.toThrow();
  });
});

describe("spawnCommandSync", () => {
  const bin = useFakeBin();

  it("delivers arguments with cmd.exe metacharacters unchanged", () => {
    bin.add("deepsec-echo", nodeLauncher("console.log(JSON.stringify(process.argv.slice(1)))"));
    const args = ["C:\\a b\\x&echo INJECTED&rem %PATH% !PATH! ^(1)|<x>\\", "", "%1", "a b"];

    const result = spawnCommandSync("deepsec-echo", args, { encoding: "utf8" });

    expect(result?.status).toBe(0);
    expect(JSON.parse(String(result?.stdout).trim())).toEqual(args);
  });

  it("reports a command that isn't on PATH", () => {
    const result = spawnCommandSync("deepsec-missing-command", [], { stdio: "ignore" });
    if (onWindows) expect(result).toBeUndefined();
    else expect((result?.error as NodeJS.ErrnoException | undefined)?.code).toBe("ENOENT");
  });
});

describe.runIf(onWindows)("Windows launchers", () => {
  const bin = useFakeBin();
  const originalNoCwdSearch = process.env.NoDefaultCurrentDirectoryInExePath;

  afterEach(() => {
    if (originalNoCwdSearch === undefined) delete process.env.NoDefaultCurrentDirectoryInExePath;
    else process.env.NoDefaultCurrentDirectoryInExePath = originalNoCwdSearch;
  });

  it("doesn't run a launcher that sits only in the working directory", () => {
    const cwd = tempDir("deepsec-cwd-");
    const marker = path.join(cwd, "ran");
    fs.writeFileSync(path.join(cwd, "deepsec-probe.cmd"), `@echo ran> "${marker}"\r\n`);

    expect(spawnCommandSync("deepsec-probe", [], { cwd, stdio: "ignore" })).toBeUndefined();
    expect(fs.existsSync(marker)).toBe(false);
  });

  it("keeps a launcher's own bare commands away from the working directory", () => {
    delete process.env.NoDefaultCurrentDirectoryInExePath;
    const cwd = tempDir("deepsec-cwd-");
    const planted = path.join(cwd, "planted-ran");
    const real = bin.file("real-ran");
    fs.writeFileSync(path.join(cwd, "deepsec-inner.cmd"), `@echo ran> "${planted}"\r\n`);
    bin.add("deepsec-inner", { sh: "", cmd: `@echo ran> "${real}"\r\n` });
    bin.add("deepsec-outer", { sh: "", cmd: "@deepsec-inner\r\n" });

    expect(spawnCommandSync("deepsec-outer", [], { cwd, stdio: "ignore" })?.status).toBe(0);
    expect(fs.existsSync(planted)).toBe(false);
    expect(fs.existsSync(real)).toBe(true);
  });

  it("refuses to run a .cmd launcher when ComSpec isn't an absolute path", () => {
    const originalComSpec = process.env.ComSpec;
    bin.add("deepsec-probe", { sh: "", cmd: "@exit /b 0\r\n" });
    delete process.env.ComSpec;
    try {
      expect(() => spawnCommandSync("deepsec-probe", [], { stdio: "ignore" })).toThrow(
        "ComSpec must be the absolute path of cmd.exe",
      );
    } finally {
      if (originalComSpec === undefined) delete process.env.ComSpec;
      else process.env.ComSpec = originalComSpec;
    }
  });

  it("runs a launcher found on PATH", () => {
    const marker = bin.file("ran");
    bin.add("deepsec-probe", { sh: "", cmd: `@echo ran> "${marker}"\r\n` });

    expect(spawnCommandSync("deepsec-probe", [], { stdio: "ignore" })?.status).toBe(0);
    expect(fs.existsSync(marker)).toBe(true);
  });

  it("stops the process a launcher started, not only cmd.exe", async () => {
    const pidFile = bin.file("pid");
    bin.add(
      "deepsec-hang",
      nodeLauncher(
        "require(`fs`).writeFileSync(process.env.DEEPSEC_PID_FILE, String(process.pid)); setInterval(() => {}, 1000)",
      ),
    );

    const child = spawnCommand("deepsec-hang", [], {
      stdio: "ignore",
      env: { ...process.env, DEEPSEC_PID_FILE: pidFile },
    });
    const readPid = () => (fs.existsSync(pidFile) ? Number(fs.readFileSync(pidFile, "utf8")) : 0);
    expect(await waitFor(() => readPid() > 0, 10_000)).toBe(true);
    const grandchild = readPid();

    stopCommand(child);

    expect(await waitFor(() => !isRunning(grandchild), 10_000)).toBe(true);
  }, 30_000);

  it.each([
    { taskkill: "can't start", fakeTaskkill: undefined },
    { taskkill: "exits with an error", fakeTaskkill: "where.exe" },
  ])("kills the command itself when taskkill $taskkill", async ({ fakeTaskkill }) => {
    const systemRoot = tempDir("deepsec-system-root-");
    fs.mkdirSync(path.join(systemRoot, "System32"));
    if (fakeTaskkill) {
      fs.copyFileSync(
        path.join(process.env.SystemRoot ?? "", "System32", fakeTaskkill),
        path.join(systemRoot, "System32", "taskkill.exe"),
      );
    }
    const child = spawnCommand("node", ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
    await new Promise((resolve) => child.once("spawn", resolve));
    const originalSystemRoot = process.env.SystemRoot;
    process.env.SystemRoot = systemRoot;
    try {
      stopCommand(child);
    } finally {
      if (originalSystemRoot === undefined) delete process.env.SystemRoot;
      else process.env.SystemRoot = originalSystemRoot;
    }
    try {
      expect(
        await waitFor(() => child.exitCode !== null || child.signalCode !== null, 10_000),
      ).toBe(true);
    } finally {
      child.kill();
    }
  }, 30_000);
});

describe("stopCommand", () => {
  it("ends a running command", async () => {
    const child = spawnCommand("node", ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
    const exited = new Promise((resolve) => child.once("exit", resolve));
    await new Promise((resolve) => child.once("spawn", resolve));

    stopCommand(child);

    await exited;
    expect(child.exitCode !== null || child.signalCode !== null).toBe(true);
  });

  it("leaves a command that already exited alone", async () => {
    const child = spawnCommand("node", ["-e", ""], { stdio: "ignore" });
    await new Promise((resolve) => child.once("exit", resolve));
    const kill = child.kill.bind(child);
    const pid = child.pid;
    let touched = false;
    child.kill = (...args) => {
      touched = true;
      return kill(...args);
    };
    Object.defineProperty(child, "pid", {
      get: () => {
        touched = true;
        return pid;
      },
    });

    stopCommand(child);

    expect(touched).toBe(false);
  });
});

describe("launching package managers", () => {
  it("goes through the command module everywhere", () => {
    const packageSources = fs
      .readdirSync(path.join(REPO_ROOT, "packages"))
      .map((name) => path.join(REPO_ROOT, "packages", name, "src"))
      .filter((dir) => fs.existsSync(dir));
    const files = [...packageSources, path.join(REPO_ROOT, "e2e")]
      .flatMap(sourceFiles)
      .filter((file) => path.basename(file) !== "command.ts");
    const bareLaunch =
      /\b(?:spawn|spawnSync|exec|execSync|execFile|execFileSync)\(\s*["'`](?:npm|npx|pnpm)\b|from\s+["']cross-spawn["']|require\(\s*["']cross-spawn["']\s*\)/;

    const offenders = files.filter((file) => bareLaunch.test(fs.readFileSync(file, "utf8")));

    expect(offenders.map((file) => path.relative(REPO_ROOT, file))).toEqual([]);
  });
});
