// One place that turns "an action's response" into "the finished result".
// Serve mode answers long actions with {job_id}; callers used to refresh
// right away (stale findings shown as current) or swallow job failures
// (MH-009). This waits for a terminal state, with a timeout, and throws on
// failure or timeout so the UI can show it.

export interface JobRow {
  id: number;
  status: string;
  detail?: string;
}

const TERMINAL = ["completed", "failed", "canceled"];

export async function awaitJob(
  result: any,
  listJobs: () => Promise<JobRow[]>,
  opts: { timeoutMs?: number; pollMs?: number } = {}
): Promise<any> {
  if (!result || typeof result !== "object" || result.job_id == null)
    return result; // synchronous action: already finished
  const timeoutMs = opts.timeoutMs ?? 10 * 60 * 1000;
  const pollMs = opts.pollMs ?? 800;
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const job = (await listJobs()).find((j) => j.id === result.job_id);
    if (job && TERMINAL.includes(job.status)) {
      if (job.status === "failed")
        throw new Error(`job ${job.id} failed: ${job.detail ?? "no detail"}`);
      if (job.status === "canceled")
        throw new Error(`job ${job.id} was canceled`);
      return job;
    }
    if (Date.now() >= deadline)
      throw new Error(
        `job ${result.job_id} still ${job?.status ?? "unknown"} after ` +
          `${Math.round(timeoutMs / 1000)}s; results may be incomplete`
      );
    await new Promise((r) => setTimeout(r, pollMs));
  }
}
