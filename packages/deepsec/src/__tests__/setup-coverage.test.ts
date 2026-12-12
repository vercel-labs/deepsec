import type { FileRecord } from "@deepsec/core";
import { describe, expect, it } from "vitest";
import {
  type CoveragePolicy,
  DEFAULT_COVERAGE_POLICY,
  type ExpandedSurfaceInventoryItem,
  evaluateCoverage,
  expandSurfaceInventory,
  groundSurfaceInventory,
  type SurfaceInventoryItem,
  validateSurfaceInventory,
} from "../setup/coverage.js";

function inventory(overrides: Partial<SurfaceInventoryItem> = {}): SurfaceInventoryItem {
  return {
    id: "api-routes",
    kind: "http",
    description: "Public API routes",
    fileGlobs: ["src/routes/**/*.ts"],
    representativeFiles: ["src/routes/users.ts"],
    exposure: "public",
    ...overrides,
  };
}

function expanded(
  overrides: Partial<ExpandedSurfaceInventoryItem> = {},
): ExpandedSurfaceInventoryItem {
  return {
    ...inventory(),
    files: ["src/routes/users.ts"],
    ...overrides,
  };
}

function candidate(filePath: string, runId = "scan-1") {
  return {
    filePath,
    lastScannedRunId: runId,
    candidates: [{}],
  } as Pick<FileRecord, "filePath" | "candidates" | "lastScannedRunId">;
}

describe("surface inventory validation and expansion", () => {
  it("reports untrusted schema values, duplicate ids, unsafe paths, and invalid regexes", () => {
    const issues = validateSurfaceInventory([
      inventory({
        id: "Not Valid",
        fileGlobs: ["../**/*.ts", "!src/private/**"],
        representativeFiles: ["/tmp/route.ts"],
        anchorPatterns: [{ source: "[", flags: "ii" }],
      }),
      inventory({ id: "api-routes" }),
      inventory({ id: "api-routes" }),
    ]);

    expect(issues.map((entry) => entry.field)).toEqual(
      expect.arrayContaining([
        "id",
        "fileGlobs[0]",
        "fileGlobs[1]",
        "representativeFiles[0]",
        "anchorPatterns[0].flags",
      ]),
    );
    expect(issues).toContainEqual(
      expect.objectContaining({ itemIndex: 2, field: "id", message: "must be unique" }),
    );
  });

  it("expands globs using scanner ignores and validates representative paths", () => {
    const result = expandSurfaceInventory(
      [
        inventory({
          representativeFiles: [
            "src/routes/users.ts",
            "src/routes/missing.ts",
            "src/outside.ts",
            "src/routes/users.test.ts",
          ],
        }),
      ],
      [
        "src/routes/users.ts",
        "src/routes/admin.ts",
        "src/routes/users.test.ts",
        "src/outside.ts",
        "node_modules/pkg/route.ts",
        "target/debug/generated.rs",
      ],
    );

    expect(result.sourceFiles).toEqual([
      "src/outside.ts",
      "src/routes/admin.ts",
      "src/routes/users.ts",
    ]);
    expect(result.items[0]?.files).toEqual(["src/routes/admin.ts", "src/routes/users.ts"]);
    expect(result.issues.map((entry) => entry.message)).toEqual(
      expect.arrayContaining([
        "representative file does not exist: src/routes/missing.ts",
        "representative file is outside fileGlobs: src/outside.ts",
        "representative file is ignored: src/routes/users.test.ts",
      ]),
    );
  });

  it("adds project-specific ignores without mutating the input universe", () => {
    const files = ["src/routes/users.ts", "src/routes/generated.ts"];
    const result = expandSurfaceInventory([inventory()], files, {
      ignoreGlobs: ["src/routes/generated.ts"],
    });

    expect(result.items[0]?.files).toEqual(["src/routes/users.ts"]);
    expect(files).toHaveLength(2);
  });

  it("grounds stale representatives and drops surfaces that contain only ignored files", () => {
    const result = groundSurfaceInventory(
      [
        inventory({
          id: "local-oidc",
          fileGlobs: ["crates/proxy/src/oidc.rs"],
          representativeFiles: ["crates/proxy/src/oidc.rs", "crates/proxy/src/config.rs"],
        }),
        inventory({
          id: "application-routes",
          fileGlobs: ["src/routes/**/*.ts"],
          representativeFiles: ["src/routes/removed.ts"],
        }),
        inventory({
          id: "fixture-clis",
          kind: "cli",
          fileGlobs: ["fixtures/**/*.mjs"],
          representativeFiles: ["fixtures/smoke/index.mjs"],
        }),
      ],
      [
        "crates/proxy/src/oidc.rs",
        "crates/proxy/src/config.rs",
        "src/routes/users.ts",
        "fixtures/smoke/index.mjs",
      ],
    );

    expect(result.issues).toEqual([]);
    expect(result.inventory.map((item) => item.id)).toEqual(["local-oidc", "application-routes"]);
    expect(result.inventory[0]).toMatchObject({
      fileGlobs: ["crates/proxy/src/oidc.rs", "crates/proxy/src/config.rs"],
      representativeFiles: ["crates/proxy/src/oidc.rs", "crates/proxy/src/config.rs"],
    });
    expect(result.inventory[1]?.representativeFiles).toEqual(["src/routes/users.ts"]);
    expect(result.changes).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          itemId: "local-oidc",
          action: "added-representative-glob",
        }),
        expect.objectContaining({
          itemId: "application-routes",
          action: "replaced-representatives",
        }),
        expect.objectContaining({ itemId: "fixture-clis", action: "dropped-surface" }),
      ]),
    );
    expect(
      expandSurfaceInventory(result.inventory, [
        "crates/proxy/src/oidc.rs",
        "crates/proxy/src/config.rs",
        "src/routes/users.ts",
      ]).issues,
    ).toEqual([]);
  });
});

describe("evaluateCoverage", () => {
  it("requires every representative on surfaces smaller than five files", () => {
    const surface = expanded({
      files: ["src/routes/users.ts", "src/routes/admin.ts", "src/routes/billing.ts"],
      representativeFiles: ["src/routes/users.ts", "src/routes/admin.ts"],
    });
    const report = evaluateCoverage({
      inventory: [surface],
      sourceFiles: surface.files,
      candidateRecords: [candidate("src/routes/users.ts")],
      scanResult: { runId: "scan-1" },
    });

    expect(report.passed).toBe(false);
    expect(report.surfaces[0]).toMatchObject({
      coveredFileCount: 1,
      coveredRepresentativeFileCount: 1,
      passed: false,
    });
    expect(report.reasons[0]).toContain("covered 1/2");
  });

  it("uses inclusive 80% representative and 50% universe boundaries for large surfaces", () => {
    const files = Array.from({ length: 10 }, (_, index) => `src/routes/r${index}.ts`);
    const representativeFiles = files.slice(0, 5);
    const passing = evaluateCoverage({
      inventory: [expanded({ files, representativeFiles })],
      sourceFiles: files,
      candidateRecords: files.slice(0, 5).map((file) => candidate(file)),
      scanResult: { runId: "scan-1" },
    });
    const failing = evaluateCoverage({
      inventory: [expanded({ files, representativeFiles })],
      sourceFiles: files,
      candidateRecords: files.slice(0, 4).map((file) => candidate(file)),
      scanResult: { runId: "scan-1" },
    });

    expect(passing.surfaces[0]).toMatchObject({
      representativeCoverageRatio: 1,
      fileCoverageRatio: 0.5,
      passed: true,
    });
    expect(failing.surfaces[0]?.reasons).toEqual(
      expect.arrayContaining([expect.stringContaining("surface file coverage 40%")]),
    );
  });

  it("always fails zero-covered sensitive kinds and public exposure", () => {
    const internalQueue = expanded({ kind: "queue", exposure: "internal" });
    const publicOther = expanded({ id: "public-other", kind: "other", exposure: "public" });
    const report = evaluateCoverage({
      inventory: [internalQueue, publicOther],
      sourceFiles: ["src/routes/users.ts"],
      candidateRecords: [],
    });

    expect(report.passed).toBe(false);
    expect(
      report.surfaces.every((surface) =>
        surface.reasons.some((reason) => reason.includes("zero covered")),
      ),
    ).toBe(true);
  });

  it("ignores stale records when a scan run id is supplied", () => {
    const report = evaluateCoverage({
      inventory: [expanded()],
      sourceFiles: ["src/routes/users.ts"],
      candidateRecords: [candidate("src/routes/users.ts", "old-scan")],
      scanResult: { runId: "new-scan" },
    });

    expect(report.candidateFileCount).toBe(0);
    expect(report.passed).toBe(false);
  });

  it("emits dominant-language warnings without independently failing coverage", () => {
    const report = evaluateCoverage({
      inventory: [expanded()],
      sourceFiles: ["src/routes/users.ts"],
      candidateRecords: [candidate("src/routes/users.ts")],
      scanResult: {
        runId: "scan-1",
        languageStats: [
          { language: "typescript", scannedFiles: 80, candidates: 0, matchRate: 0 },
          { language: "python", scannedFiles: 20, candidates: 2, matchRate: 0.1 },
        ],
      },
    });

    expect(report.passed).toBe(true);
    expect(report.languageWarnings).toEqual([
      expect.objectContaining({ language: "typescript", sourceShare: 0.8 }),
    ]);
  });

  it("fails only when a new matcher exceeds the strict breadth boundary", () => {
    const files = Array.from({ length: 200 }, (_, index) => `src/routes/r${index}.ts`);
    const surfaceFiles = files.slice(0, 40);
    const surface = expanded({
      files: surfaceFiles,
      representativeFiles: surfaceFiles.slice(0, 5),
    });
    const atBoundary = evaluateCoverage({
      inventory: [surface],
      sourceFiles: files,
      candidateRecords: surfaceFiles.map((file) => candidate(file)),
      newMatcherHits: { "generated-route": files.slice(0, 40) },
      scanResult: { runId: "scan-1" },
    });
    const aboveBoundary = evaluateCoverage({
      inventory: [surface],
      sourceFiles: files,
      candidateRecords: surfaceFiles.map((file) => candidate(file)),
      newMatcherHits: { "generated-route": files.slice(0, 41) },
      scanResult: { runId: "scan-1" },
    });

    expect(DEFAULT_COVERAGE_POLICY.matcherMaximumSourceRatio).toBe(0.2);
    expect(DEFAULT_COVERAGE_POLICY.matcherSourceRatioMinimumFiles).toBe(200);
    expect(DEFAULT_COVERAGE_POLICY.matcherSmallRepoMaximumSourceRatio).toBe(0.8);
    expect(atBoundary.passed).toBe(true);
    expect(atBoundary.explosionWarnings).toEqual([]);
    expect(aboveBoundary.passed).toBe(false);
    expect(aboveBoundary.explosionWarnings[0]).toMatchObject({
      matcherSlug: "generated-route",
      matchedFiles: 41,
      sourceRatio: 41 / 200,
    });
  });

  it("does not reject a one-file or two-file matcher in a tiny repository below smallSurfaceFileThreshold", () => {
    const oneFileReport = evaluateCoverage({
      inventory: [expanded()],
      sourceFiles: ["src/routes/users.ts", "src/helper.ts"],
      candidateRecords: [candidate("src/routes/users.ts")],
      newMatcherHits: { "generated-route": ["src/routes/users.ts"] },
      scanResult: { runId: "scan-1" },
    });

    expect(oneFileReport.passed).toBe(true);
    expect(oneFileReport.explosionWarnings).toEqual([]);

    const twoFileReport = evaluateCoverage({
      inventory: [expanded()],
      sourceFiles: ["src/routes/users.ts", "src/helper.ts"],
      candidateRecords: [candidate("src/routes/users.ts")],
      newMatcherHits: { "generated-route": ["src/routes/users.ts", "src/helper.ts"] },
      scanResult: { runId: "scan-1" },
    });

    expect(twoFileReport.passed).toBe(true);
    expect(twoFileReport.explosionWarnings).toEqual([]);
  });

  it("allows legitimate broad matchers in small repos while blocking catch-all explosions above 80%", () => {
    const smallRepoFiles = Array.from({ length: 87 }, (_, index) => `app/file_${index}.rb`);
    const componentFiles = smallRepoFiles.slice(0, 26);
    const smallRepoReport = evaluateCoverage({
      inventory: [
        expanded({
          id: "view-components",
          fileGlobs: ["app/file_*.rb"],
          files: componentFiles,
          representativeFiles: componentFiles.slice(0, 5),
        }),
      ],
      sourceFiles: smallRepoFiles,
      candidateRecords: componentFiles.map((file) => candidate(file)),
      newMatcherHits: { "component-entry": componentFiles },
      scanResult: { runId: "scan-1" },
    });

    expect(smallRepoReport.passed).toBe(true);
    expect(smallRepoReport.explosionWarnings).toEqual([]);

    const smallRepoOverCap = evaluateCoverage({
      inventory: [
        expanded({
          id: "view-components",
          fileGlobs: ["app/file_*.rb"],
          files: componentFiles,
          representativeFiles: componentFiles.slice(0, 5),
        }),
      ],
      sourceFiles: smallRepoFiles,
      candidateRecords: componentFiles.map((file) => candidate(file)),
      newMatcherHits: { "catch-all": smallRepoFiles.slice(0, 70) },
      scanResult: { runId: "scan-1" },
    });

    expect(smallRepoOverCap.passed).toBe(false);
    expect(smallRepoOverCap.explosionWarnings[0]).toMatchObject({
      matcherSlug: "catch-all",
      matchedFiles: 70,
      sourceRatio: 70 / 87,
    });
    expect(smallRepoOverCap.explosionWarnings[0]?.reason).toContain("500-file or 80% limit");

    const smallRepoCatchAll = evaluateCoverage({
      inventory: [
        expanded({
          id: "view-components",
          fileGlobs: ["app/file_*.rb"],
          files: componentFiles,
          representativeFiles: componentFiles.slice(0, 5),
        }),
      ],
      sourceFiles: smallRepoFiles,
      candidateRecords: componentFiles.map((file) => candidate(file)),
      newMatcherHits: { "catch-all": smallRepoFiles },
      scanResult: { runId: "scan-1" },
    });

    expect(smallRepoCatchAll.passed).toBe(false);
    expect(smallRepoCatchAll.explosionWarnings[0]?.matchedFiles).toBe(87);

    const largeSurfaceSmallRepo = Array.from({ length: 150 }, (_, index) => `src/f${index}.ts`);
    const largeSurfaceSubset = largeSurfaceSmallRepo.slice(0, 60);
    const largeSurfaceReport = evaluateCoverage({
      inventory: [
        expanded({
          files: largeSurfaceSmallRepo.slice(0, 100),
          representativeFiles: largeSurfaceSmallRepo.slice(0, 5),
        }),
      ],
      sourceFiles: largeSurfaceSmallRepo,
      candidateRecords: largeSurfaceSubset.map((file) => candidate(file)),
      newMatcherHits: { "generated-route": largeSurfaceSubset },
      scanResult: { runId: "scan-1" },
    });

    expect(largeSurfaceReport.passed).toBe(true);
    expect(largeSurfaceReport.explosionWarnings).toEqual([]);

    const belowThresholdFiles = Array.from({ length: 199 }, (_, index) => `src/f${index}.ts`);
    const belowThresholdAtCap = evaluateCoverage({
      inventory: [
        expanded({
          files: belowThresholdFiles.slice(0, 159),
          representativeFiles: belowThresholdFiles.slice(0, 5),
        }),
      ],
      sourceFiles: belowThresholdFiles,
      candidateRecords: belowThresholdFiles.slice(0, 159).map((file) => candidate(file)),
      newMatcherHits: { "generated-route": belowThresholdFiles.slice(0, 159) },
      scanResult: { runId: "scan-1" },
    });

    expect(belowThresholdAtCap.passed).toBe(true);
    expect(belowThresholdAtCap.explosionWarnings).toEqual([]);

    const belowThresholdOverCap = evaluateCoverage({
      inventory: [
        expanded({
          files: belowThresholdFiles.slice(0, 160),
          representativeFiles: belowThresholdFiles.slice(0, 5),
        }),
      ],
      sourceFiles: belowThresholdFiles,
      candidateRecords: belowThresholdFiles.slice(0, 160).map((file) => candidate(file)),
      newMatcherHits: { "generated-route": belowThresholdFiles.slice(0, 160) },
      scanResult: { runId: "scan-1" },
    });

    expect(belowThresholdOverCap.passed).toBe(false);
    expect(belowThresholdOverCap.explosionWarnings[0]).toMatchObject({
      matcherSlug: "generated-route",
      matchedFiles: 160,
      sourceRatio: 160 / 199,
    });

    const twentyFiles = Array.from({ length: 20 }, (_, index) => `src/f${index}.ts`);
    const atSmallRatioCap = evaluateCoverage({
      inventory: [
        expanded({
          files: twentyFiles.slice(0, 16),
          representativeFiles: twentyFiles.slice(0, 5),
        }),
      ],
      sourceFiles: twentyFiles,
      candidateRecords: twentyFiles.slice(0, 16).map((file) => candidate(file)),
      newMatcherHits: { "broad-route": twentyFiles.slice(0, 16) },
      scanResult: { runId: "scan-1" },
    });

    expect(atSmallRatioCap.passed).toBe(true);
    expect(atSmallRatioCap.explosionWarnings).toEqual([]);

    const overSmallRatioCap = evaluateCoverage({
      inventory: [
        expanded({
          files: twentyFiles.slice(0, 16),
          representativeFiles: twentyFiles.slice(0, 5),
        }),
      ],
      sourceFiles: twentyFiles,
      candidateRecords: twentyFiles.slice(0, 16).map((file) => candidate(file)),
      newMatcherHits: { "catch-all": twentyFiles.slice(0, 17) },
      scanResult: { runId: "scan-1" },
    });

    expect(overSmallRatioCap.passed).toBe(false);
    expect(overSmallRatioCap.explosionWarnings[0]).toMatchObject({
      matcherSlug: "catch-all",
      matchedFiles: 17,
      sourceRatio: 17 / 20,
    });
  });

  it("enforces custom ratio overrides and fails closed if small-repo ratio is omitted at runtime", () => {
    const smallFiles = Array.from({ length: 10 }, (_, index) => `src/routes/r${index}.ts`);
    const customFloorReport = evaluateCoverage({
      inventory: [
        expanded({
          files: smallFiles,
          representativeFiles: smallFiles.slice(0, 5),
        }),
      ],
      sourceFiles: smallFiles,
      candidateRecords: smallFiles.slice(0, 5).map((file) => candidate(file)),
      newMatcherHits: { "generated-route": smallFiles.slice(0, 3) },
      scanResult: { runId: "scan-1" },
      policy: {
        ...DEFAULT_COVERAGE_POLICY,
        matcherSourceRatioMinimumFiles: 5,
      },
    });

    expect(customFloorReport.passed).toBe(false);
    expect(customFloorReport.explosionWarnings[0]).toMatchObject({
      matcherSlug: "generated-route",
      matchedFiles: 3,
      sourceRatio: 0.3,
    });

    const hundredFiles = Array.from({ length: 100 }, (_, index) => `src/routes/r${index}.ts`);
    const customMaxFilesReport = evaluateCoverage({
      inventory: [
        expanded({
          files: hundredFiles.slice(0, 31),
          representativeFiles: hundredFiles.slice(0, 5),
        }),
      ],
      sourceFiles: hundredFiles,
      candidateRecords: hundredFiles.slice(0, 31).map((file) => candidate(file)),
      newMatcherHits: { "generated-route": hundredFiles.slice(0, 31) },
      scanResult: { runId: "scan-1" },
      policy: {
        ...DEFAULT_COVERAGE_POLICY,
        matcherMaximumFiles: 30,
      },
    });

    expect(customMaxFilesReport.passed).toBe(false);
    expect(customMaxFilesReport.explosionWarnings[0]).toMatchObject({
      matcherSlug: "generated-route",
      matchedFiles: 31,
      sourceRatio: 0.31,
    });

    const customSmallBoundsReport = evaluateCoverage({
      inventory: [
        expanded({
          files: hundredFiles.slice(0, 61),
          representativeFiles: hundredFiles.slice(0, 5),
        }),
      ],
      sourceFiles: hundredFiles,
      candidateRecords: hundredFiles.slice(0, 61).map((file) => candidate(file)),
      newMatcherHits: { "generated-route": hundredFiles.slice(0, 61) },
      scanResult: { runId: "scan-1" },
      policy: {
        ...DEFAULT_COVERAGE_POLICY,
        matcherSmallRepoMaximumSourceRatio: 0.6,
      },
    });

    expect(customSmallBoundsReport.passed).toBe(false);
    expect(customSmallBoundsReport.explosionWarnings[0]).toMatchObject({
      matcherSlug: "generated-route",
      matchedFiles: 61,
      sourceRatio: 0.61,
    });

    const { matcherSmallRepoMaximumSourceRatio: _omitted, ...legacyPolicy } =
      DEFAULT_COVERAGE_POLICY;
    const omittedSmallRatioReport = evaluateCoverage({
      inventory: [
        expanded({
          files: hundredFiles.slice(0, 25),
          representativeFiles: hundredFiles.slice(0, 5),
        }),
      ],
      sourceFiles: hundredFiles,
      candidateRecords: hundredFiles.slice(0, 25).map((file) => candidate(file)),
      newMatcherHits: { "generated-route": hundredFiles.slice(0, 25) },
      scanResult: { runId: "scan-1" },
      policy: legacyPolicy as CoveragePolicy,
    });

    expect(omittedSmallRatioReport.passed).toBe(false);
    expect(omittedSmallRatioReport.explosionWarnings[0]).toMatchObject({
      matcherSlug: "generated-route",
      matchedFiles: 25,
      sourceRatio: 0.25,
    });
  });
});
