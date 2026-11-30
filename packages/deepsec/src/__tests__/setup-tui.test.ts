import { EventEmitter } from "node:events";
import { stripVTControlCharacters } from "node:util";
import { render, renderToString } from "ink";
import { createElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Dashboard, prepareTerminalInput, type TuiSnapshot } from "../setup/tui.js";

afterEach(() => vi.useRealTimers());

describe("setup TUI", () => {
  it("refs and resumes stdin before handing the terminal to readline", () => {
    const input = {
      setRawMode: vi.fn(),
      ref: vi.fn(),
      resume: vi.fn(),
    };

    prepareTerminalInput(input);

    expect(input.setRawMode).toHaveBeenCalledWith(false);
    expect(input.ref).toHaveBeenCalledOnce();
    expect(input.resume).toHaveBeenCalledOnce();
  });

  it("renders phase state, current metrics, and sanitized log lines", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-08-03T12:02:14Z"));
    const snapshot: TuiSnapshot = {
      projectId: "vercel-sql",
      startedAt: new Date("2026-08-03T12:00:00Z").getTime(),
      phases: {
        install: { status: "complete", durationMs: 7_000 },
        coverage: { status: "running" },
      },
      activePhase: "coverage",
      activeMessage: "matcher attempt 1/2",
      metrics: { "candidate files": 22, "uncovered surfaces": 2 },
      logs: [{ id: 1, level: "info", message: "accepted generated matcher" }],
      logOffset: 0,
      verbose: false,
    };

    const output = renderToString(
      createElement(Dashboard, {
        snapshot,
        onScroll: () => undefined,
        onFollow: () => undefined,
        onVerbose: () => undefined,
      }),
      { columns: 100 },
    );

    expect(output).toContain("deepsec setup · vercel-sql");
    expect(output).toContain("✓ Install");
    expect(output).toContain("● Coverage");
    expect(output).toContain("candidate files: 22");
    expect(output).toContain("accepted generated matcher");
  });

  it("fills the terminal height and expands the log viewport", () => {
    const snapshot: TuiSnapshot = {
      projectId: "tall-terminal",
      startedAt: Date.now(),
      phases: { process: { status: "running" } },
      activePhase: "process",
      activeMessage: "Investigating candidates",
      metrics: {},
      logs: Array.from({ length: 20 }, (_, index) => ({
        id: index + 1,
        level: "info" as const,
        message: `log ${index + 1}`,
      })),
      logOffset: 0,
      verbose: false,
    };

    const output = renderToString(
      createElement(Dashboard, {
        snapshot,
        onScroll: () => undefined,
        onFollow: () => undefined,
        onVerbose: () => undefined,
        terminalSize: { columns: 100, rows: 32 },
      }),
      { columns: 100 },
    );

    expect(output.split("\n")).toHaveLength(32);
    expect(output).toContain("log 8");
    expect(output).toContain("log 20");
    expect(output).not.toContain("log 7\n");
  });

  it("replaces the live panels with results and next steps when the run finishes", () => {
    const output = renderResults({ selected: 0 });

    expect(output.split("\n")).toHaveLength(28);
    expect(output).toContain("✓ Done in 2m 14s");
    expect(output).toContain("48 potential findings in 75 investigated files");
    expect(output).toContain("CRIT 3  HIGH 15  MED 13  HBUG 5  BUG 12");
    expect(output).not.toContain("LOW");
    expect(output).toContain("gpt-5.6-sol · xhigh · $41.27");
    expect(output).toContain("❯ Revalidate the findings (recommended)");
    expect(output).toContain("  Fix them with your coding agent");
    expect(output).toContain("These findings come from one investigation pass");
    expect(output).toContain("↑/↓ select · Enter confirm · q exit");
    expect(output).not.toContain("Logs");
    expect(output).not.toContain("Ctrl-C cancel safely");
  });

  it("explains the selected next step", () => {
    const output = renderResults({ selected: 1 });

    expect(output).toContain("❯ Fix them with your coding agent");
    expect(output).toContain("Copies a prompt to the clipboard");
    expect(output).not.toContain("one investigation pass");
  });

  it("offers only an exit when the run found nothing", () => {
    const output = renderResults({
      findingCount: 0,
      findingsBySeverity: {},
      costUsd: 0,
      selected: 0,
    });

    expect(output).toContain("No findings in 75 investigated files");
    expect(output).toContain("gpt-5.6-sol · xhigh");
    expect(output).not.toContain("$");
    expect(output).toContain("❯ Exit");
    expect(output).not.toContain("Revalidate");
    expect(output).toContain("Enter exit");
  });

  it("selects and confirms a next step from the keyboard without cancelling the run", async () => {
    const stdin = new FakeStdin();
    const onCancel = vi.fn();
    const onScroll = vi.fn();
    const onSelect = vi.fn();
    const onChoose = vi.fn();
    const instance = render(
      createElement(Dashboard, {
        snapshot: resultsSnapshot({ selected: 1 }),
        onCancel,
        onScroll,
        onFollow: () => undefined,
        onVerbose: () => undefined,
        onSelect,
        onChoose,
        terminalSize: { columns: 100, rows: 28 },
      }),
      {
        stdin: stdin as unknown as NodeJS.ReadStream,
        stdout: new FakeStdout() as unknown as NodeJS.WriteStream,
        exitOnCtrlC: false,
        patchConsole: false,
      },
    );

    try {
      stdin.press("\u001B[A");
      await vi.waitFor(() => expect(onSelect).toHaveBeenLastCalledWith(-1));
      stdin.press("\u001B[B");
      await vi.waitFor(() => expect(onSelect).toHaveBeenLastCalledWith(1));
      stdin.press("\r");
      await vi.waitFor(() => expect(onChoose).toHaveBeenLastCalledWith("fix"));
      for (const key of ["q", "\u0003", "\u001B"]) {
        onChoose.mockClear();
        stdin.press(key);
        await vi.waitFor(() => expect(onChoose).toHaveBeenCalledWith("exit"));
      }
      expect(onScroll).not.toHaveBeenCalled();
      expect(onCancel).not.toHaveBeenCalled();
    } finally {
      instance.unmount();
    }
  });
});

function resultsSnapshot(results: Partial<NonNullable<TuiSnapshot["results"]>>): TuiSnapshot {
  const startedAt = new Date("2026-08-03T12:00:00Z").getTime();
  return {
    projectId: "app",
    startedAt,
    phases: { process: { status: "complete", durationMs: 120_000 } },
    metrics: {},
    logs: [{ id: 1, level: "info", message: "AI investigation completed (2m 0s)" }],
    logOffset: 0,
    verbose: false,
    results: {
      findingCount: 48,
      analysisCount: 75,
      findingsBySeverity: { CRITICAL: 3, HIGH: 15, MEDIUM: 13, HIGH_BUG: 5, BUG: 12 },
      model: "gpt-5.6-sol",
      thinkingLevel: "xhigh",
      costUsd: 41.27,
      finishedAt: startedAt + 134_000,
      selected: 0,
      ...results,
    },
  };
}

function renderResults(results: Partial<NonNullable<TuiSnapshot["results"]>>): string {
  return stripVTControlCharacters(
    renderToString(
      createElement(Dashboard, {
        snapshot: resultsSnapshot(results),
        onScroll: () => undefined,
        onFollow: () => undefined,
        onVerbose: () => undefined,
        terminalSize: { columns: 100, rows: 28 },
      }),
      { columns: 100 },
    ),
  );
}

class FakeStdin extends EventEmitter {
  isTTY = true;
  private data: string | null = null;
  setEncoding() {}
  setRawMode() {}
  resume() {}
  pause() {}
  ref() {}
  unref() {}
  read() {
    const data = this.data;
    this.data = null;
    return data;
  }
  press(data: string) {
    this.data = data;
    this.emit("readable");
  }
}

class FakeStdout extends EventEmitter {
  columns = 100;
  rows = 28;
  write() {
    return true;
  }
}
