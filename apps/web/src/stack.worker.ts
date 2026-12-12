/// <reference lib="webworker" />
import { analyzeStack, audit, parsePolicy, type FileReport, type StackFile, type StackReport } from "@redline/core";

export type WorkerIn = { id: number; files: StackFile[]; policy: string };
export type WorkerOut = { id: number; progress: number } | { id: number; result: StackReport; policyErrors: string[] } | { id: number; error: string };

/** The audit runs here, off the page, so a large stack never freezes typing. Progress is sent per file. */
self.onmessage = (e: MessageEvent<WorkerIn>) => {
  const { id, files, policy } = e.data;
  try {
    const { policy: p, errors } = parsePolicy(policy);
    const reports: FileReport[] = [];
    files.forEach((f, i) => {
      reports.push(audit(f.name, f.text, f.kind));
      (self as unknown as Worker).postMessage({ id, progress: (i + 1) / files.length } satisfies WorkerOut);
    });
    const result = analyzeStack(files, { reports, policy: p });
    (self as unknown as Worker).postMessage({ id, result, policyErrors: errors } satisfies WorkerOut);
  } catch (err) {
    (self as unknown as Worker).postMessage({ id, error: (err as Error).message } satisfies WorkerOut);
  }
};
