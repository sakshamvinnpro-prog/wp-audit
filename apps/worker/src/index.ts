import { pathToFileURL } from "node:url";

/**
 * Entry point for the WP Audit static analysis worker.
 * Untrusted WordPress plugin files are analyzed statically and never executed.
 */
export function getWorkerInfo(): { name: string; status: string } {
  return {
    name: "wp-audit-worker",
    status: "ready",
  };
}

const entryArg = process.argv[1];
if (entryArg && import.meta.url === pathToFileURL(entryArg).href) {
  const info = getWorkerInfo();
  console.log(`${info.name}: ${info.status}`);
}
