// Run: npm run test:jobs (compiles src/lib/jobs.ts, then node --test).
import test from "node:test";
import assert from "node:assert/strict";
import { awaitJob } from "../.test-build/jobs.js";

const rows = (...seq) => {
  let i = 0;
  return async () => [seq[Math.min(i++, seq.length - 1)]];
};

test("synchronous result passes through without polling", async () => {
  assert.deepEqual(await awaitJob({ ok: 1 }, async () => { throw new Error("no"); }), { ok: 1 });
});

test("waits until the job completes (does not return while running)", async () => {
  const list = rows({ id: 7, status: "running" }, { id: 7, status: "running" },
    { id: 7, status: "completed" });
  const r = await awaitJob({ job_id: 7 }, list, { pollMs: 1 });
  assert.equal(r.status, "completed");
});

test("failed job throws with its detail", async () => {
  const list = rows({ id: 3, status: "failed", detail: "ValueError: boom" });
  await assert.rejects(awaitJob({ job_id: 3 }, list, { pollMs: 1 }), /boom/);
});

test("hung job times out instead of polling forever", async () => {
  const list = rows({ id: 9, status: "running" });
  await assert.rejects(
    awaitJob({ job_id: 9 }, list, { pollMs: 1, timeoutMs: 30 }), /still running/);
});

test("interrupted job rejects within one poll, naming the status (MH1-JOB-002)", async () => {
  const list = rows({ id: 5, status: "running" }, { id: 5, status: "interrupted" });
  await assert.rejects(awaitJob({ job_id: 5 }, list, { pollMs: 1 }), /interrupted/);
});
