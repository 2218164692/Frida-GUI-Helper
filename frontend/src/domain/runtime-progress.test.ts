/**
 * `runtime:progress` reducer: job creation, formatting, phase order, isolation,
 * and the bounded history.
 *
 * Pure data in, pure data out — the events are literals, so the fold is pinned
 * without a store, a Tauri host, or a clock.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { RuntimePhase, RuntimeProgressEvent } from "../ipc/types.ts";
import {
  MAX_PROGRESS_JOBS,
  activeJobs,
  applyRuntimeProgress,
  formatBytes,
  jobById,
  jobPrefixedBy,
  jobsFor,
  jobStatus,
  latestJob,
  type RuntimeJob
} from "./runtime-progress.ts";

const AT = "2025-01-01T00:00:00.000Z";

function event(
  overrides: Partial<RuntimeProgressEvent> & { jobId?: string; phase?: RuntimePhase; seq?: number }
): RuntimeProgressEvent {
  return {
    seq: 1,
    at: AT,
    jobId: "job-1",
    phase: "download",
    stage: "fetching",
    downloadedBytes: 0,
    ...overrides
  };
}

/** Folds a list of events, in order, into an empty book. */
function fold(events: readonly RuntimeProgressEvent[]): readonly RuntimeJob[] {
  return events.reduce<readonly RuntimeJob[]>(
    (book, next) => applyRuntimeProgress(book, next),
    []
  );
}

describe("formatBytes", () => {
  it("keeps whole bytes and one decimal above them", () => {
    assert.equal(formatBytes(0), "0 B");
    assert.equal(formatBytes(512), "512 B");
    assert.equal(formatBytes(1024), "1.0 KB");
    assert.equal(formatBytes(1536), "1.5 KB");
    assert.equal(formatBytes(5 * 1024 * 1024), "5.0 MB");
  });

  it("keeps two decimals at gigabyte scale", () => {
    assert.equal(formatBytes(1024 ** 3), "1.00 GB");
    assert.equal(formatBytes(2.5 * 1024 ** 3), "2.50 GB");
  });

  it("refuses negative and non-finite input instead of printing NaN", () => {
    assert.equal(formatBytes(-1), "0 B");
    assert.equal(formatBytes(Number.NaN), "0 B");
    assert.equal(formatBytes(Number.POSITIVE_INFINITY), "0 B");
  });
});

describe("job creation", () => {
  it("turns the first event into a job with its labels already formatted", () => {
    const book = fold([
      event({
        phase: "download",
        stage: "fetching",
        version: "17.2.17",
        asset: "frida-server-17.2.17-android-arm64.xz",
        abi: "arm64-v8a",
        downloadedBytes: 512 * 1024,
        totalBytes: 2 * 1024 * 1024,
        percent: 25,
        at: AT
      })
    ]);

    const job = book[0];
    assert.ok(job !== undefined);
    assert.equal(job.jobId, "job-1");
    assert.equal(job.phase, "download");
    assert.equal(job.version, "17.2.17");
    assert.equal(job.abi, "arm64-v8a");
    assert.equal(job.downloadedLabel, "512.0 KB");
    assert.equal(job.totalLabel, "2.0 MB");
    assert.equal(job.percent, 25);
    assert.equal(job.status, "active");
    assert.equal(job.startedAt, AT);
    assert.equal(job.updates, 1);
  });

  it("derives the percent from bytes when the event omits one", () => {
    const job = fold([event({ downloadedBytes: 512, totalBytes: 2048 })])[0];

    assert.equal(job?.percent, 25);
  });

  it("leaves the percent unknown when there is no percent and no total", () => {
    const job = fold([event({ downloadedBytes: 900 })])[0];

    assert.equal(job?.percent, null);
    assert.equal(job?.totalLabel, null);
  });

  it("keeps the newest job first and settles into the documented statuses", () => {
    const book = fold([
      event({ jobId: "a", phase: "resolve", seq: 1 }),
      event({ jobId: "b", phase: "done", seq: 2 })
    ]);

    assert.deepEqual(
      book.map((job) => [job.jobId, job.status]),
      [
        ["b", "done"],
        ["a", "active"]
      ]
    );
    assert.equal(jobStatus("failed"), "failed");
    assert.equal(jobStatus("verify"), "active");
  });
});

describe("phase transitions", () => {
  const phases: readonly RuntimePhase[] = ["resolve", "download", "verify", "install", "done"];

  it("walks resolve, download, verify, install, and done in order", () => {
    const book = fold(
      phases.map((phase, index) =>
        event({
          phase,
          stage: phase,
          seq: index + 1,
          downloadedBytes: index * 1024 * 1024,
          totalBytes: 4 * 1024 * 1024
        })
      )
    );

    const job = book[0];
    assert.equal(job?.phase, "done");
    assert.equal(job?.stage, "done");
    assert.equal(job?.status, "done");
    assert.equal(job?.percent, 100);
    assert.equal(job?.updates, phases.length);
  });

  it("pins the percent at 100 on done even when the bytes disagree", () => {
    const job = fold([
      event({ phase: "download", downloadedBytes: 1024, totalBytes: 4096, percent: 25, seq: 1 }),
      event({ phase: "done", downloadedBytes: 4096, totalBytes: 4096, percent: 12, seq: 2 })
    ])[0];

    assert.equal(job?.percent, 100);
  });

  it("keeps the last percent on a failure and marks the job failed", () => {
    const job = fold([
      event({ phase: "download", percent: 40, seq: 1 }),
      event({ phase: "failed", stage: "checksum", message: "digest mismatch", seq: 2 })
    ])[0];

    assert.equal(job?.status, "failed");
    assert.equal(job?.percent, 40);
    assert.equal(job?.message, "digest mismatch");
    assert.equal(job?.stage, "checksum");
  });

  it("never moves the pipeline backwards", () => {
    const job = fold([
      event({ phase: "install", stage: "installing", seq: 1 }),
      event({ phase: "download", stage: "fetching", seq: 2 })
    ])[0];

    assert.equal(job?.phase, "install");
    assert.equal(job?.stage, "installing");
  });

  it("ignores a byte count that would move the bar backwards", () => {
    const job = fold([
      event({ downloadedBytes: 2048, totalBytes: 4096, seq: 1 }),
      event({ downloadedBytes: 1024, totalBytes: 4096, seq: 2 })
    ])[0];

    assert.equal(job?.downloadedBytes, 2048);
    assert.equal(job?.percent, 50);
  });
});

describe("isolation and replay", () => {
  it("keeps concurrent jobs apart by jobId", () => {
    const book = fold([
      event({ jobId: "adb", phase: "download", percent: 10, seq: 1 }),
      event({ jobId: "server", phase: "download", percent: 80, seq: 2 }),
      event({ jobId: "adb", phase: "download", percent: 60, seq: 3 })
    ]);

    assert.equal(book.length, 2);
    assert.equal(jobById(book, "adb")?.percent, 60);
    assert.equal(jobById(book, "server")?.percent, 80);
    assert.equal(book.map((job) => job.jobId).join(","), "server,adb");
  });

  it("drops a replayed or out-of-order event", () => {
    const first = fold([
      event({ phase: "verify", seq: 5 }),
      event({ phase: "done", seq: 6 })
    ]);
    const after = applyRuntimeProgress(first, event({ phase: "download", seq: 4 }));

    assert.equal(after, first);
  });

  it("treats a settled job as final", () => {
    const first = fold([event({ phase: "failed", seq: 1 })]);
    const after = applyRuntimeProgress(first, event({ phase: "done", seq: 2 }));

    assert.equal(after, first);
    assert.equal(jobById(after, "job-1")?.status, "failed");
  });

  it("reports the newest update and the active subset", () => {
    const book = fold([
      event({ jobId: "settled", phase: "done", seq: 1 }),
      event({ jobId: "running", phase: "download", seq: 9 })
    ]);

    assert.equal(latestJob(book)?.jobId, "running");
    assert.deepEqual(
      activeJobs(book).map((job) => job.jobId),
      ["running"]
    );
    assert.equal(latestJob([]), null);
    assert.equal(jobById(book, "unknown"), null);
  });
});

describe("one book, two panels", () => {
  it("splits jobs by the command that started them", () => {
    const book = fold([
      event({ jobId: "server-ff-1", phase: "download", seq: 1 }),
      event({ jobId: "frida-aa-2", phase: "download", seq: 2 }),
      event({ jobId: "adb-bb-3", phase: "done", seq: 3 }),
      event({ jobId: "unclaimed", phase: "done", seq: 4 })
    ]);

    assert.deepEqual(
      jobsFor(book, ["server"], 4).map((job) => job.jobId),
      ["server-ff-1"]
    );
    assert.deepEqual(
      jobsFor(book, ["adb", "frida"], 4).map((job) => job.jobId),
      ["adb-bb-3", "frida-aa-2"]
    );
    assert.equal(jobPrefixedBy(book[0], "unclaimed"), false);
    assert.equal(jobsFor(book, ["adb", "frida"], 1).length, 1);
  });
});

describe("bounded history", () => {
  it(`never keeps more than ${MAX_PROGRESS_JOBS} jobs`, () => {
    const book = fold(
      Array.from({ length: MAX_PROGRESS_JOBS + 8 }, (_, index) =>
        event({ jobId: `job-${index}`, phase: "done", seq: index + 1 })
      )
    );

    assert.equal(book.length, MAX_PROGRESS_JOBS);
    // The newest survive; the oldest settled job is what got dropped.
    assert.equal(book[0]?.jobId, `job-${MAX_PROGRESS_JOBS + 7}`);
    assert.equal(jobById(book, "job-0"), null);
  });

  it("evicts a settled job before an active one", () => {
    const settled = Array.from({ length: MAX_PROGRESS_JOBS - 1 }, (_, index) =>
      event({ jobId: `settled-${index}`, phase: "done", seq: index + 1 })
    );
    const active = event({ jobId: "active", phase: "download", seq: 100 });
    const book = fold([...settled, active, event({ jobId: "new", phase: "done", seq: 101 })]);

    assert.equal(book.length, MAX_PROGRESS_JOBS);
    assert.ok(jobById(book, "active") !== null);
    assert.ok(jobById(book, "new") !== null);
    // `settled-0` was the oldest settled job, so it is the one that went.
    assert.equal(jobById(book, "settled-0"), null);
  });
});
