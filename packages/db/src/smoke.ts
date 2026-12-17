import { randomUUID } from "node:crypto";
import { eq } from "drizzle-orm";
import { createDb } from "./client.js";
import { findings, scans, users } from "./schema.js";

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) {
    throw new Error(`Smoke check failed: ${message}`);
  }
}

function getValidatedLocalDatabaseUrl(): string {
  const databaseUrl = process.env.DATABASE_URL;
  assert(databaseUrl, "DATABASE_URL environment variable is not set.");

  let parsed: URL;
  try {
    parsed = new URL(databaseUrl);
  } catch {
    throw new Error("DATABASE_URL is not a valid URL.");
  }

  const allowedHosts = new Set(["localhost", "127.0.0.1"]);
  assert(
    allowedHosts.has(parsed.hostname),
    `Refusing to run smoke script against non-local host '${parsed.hostname}'. Only localhost or 127.0.0.1 is allowed.`,
  );

  return databaseUrl;
}

async function runSmokeTest(): Promise<void> {
  const databaseUrl = getValidatedLocalDatabaseUrl();
  const { db, pool } = createDb(databaseUrl);

  const uniqueEmail = `smoke-${randomUUID()}@example.local`;
  let createdUserId: string | null = null;

  try {
    const [insertedUser] = await db.insert(users).values({ email: uniqueEmail }).returning();
    assert(insertedUser?.id, "Expected inserted user row to return an id.");
    createdUserId = insertedUser.id;

    const [insertedScan] = await db
      .insert(scans)
      .values({
        userId: createdUserId,
        pluginName: "smoke-fixture-plugin",
        originalFilename: "smoke-fixture-plugin.zip",
        fileSha256: "0".repeat(64),
      })
      .returning();

    assert(insertedScan?.id, "Expected inserted scan row to return an id.");
    assert(
      insertedScan.status === "queued",
      `Expected default status 'queued', got ${insertedScan.status}`,
    );
    assert(
      insertedScan.attempts === 0,
      `Expected default attempts 0, got ${insertedScan.attempts}`,
    );

    const insertedFindings = await db
      .insert(findings)
      .values([
        {
          scanId: insertedScan.id,
          file: "smoke-plugin.php",
          line: 12,
          severity: "high",
          confidence: "high",
          ruleIds: ["WordPress.Security.NonceVerification.Missing"],
          message: "Processing form data without nonce verification.",
          snippet: "$note = $_POST['note'];",
        },
        {
          scanId: insertedScan.id,
          file: "smoke-plugin.php",
          line: 24,
          severity: "critical",
          confidence: "medium",
          ruleIds: ["WordPress.DB.PreparedSQL.NotPrepared"],
          message: "Use placeholders and $wpdb->prepare().",
          snippet: "$wpdb->get_row($sql);",
        },
      ])
      .returning();

    assert(
      insertedFindings.length === 2,
      `Expected 2 inserted findings, got ${insertedFindings.length}`,
    );

    const readScans = await db.select().from(scans).where(eq(scans.id, insertedScan.id));
    assert(readScans.length === 1, `Expected 1 scan on readback, got ${readScans.length}`);

    const readFindings = await db
      .select()
      .from(findings)
      .where(eq(findings.scanId, insertedScan.id));
    assert(
      readFindings.length === 2,
      `Expected 2 findings on readback, got ${readFindings.length}`,
    );

    // Deleting the user must cascade to scans and findings.
    await db.delete(users).where(eq(users.id, createdUserId));
    createdUserId = null;

    const scansAfterDelete = await db.select().from(scans).where(eq(scans.id, insertedScan.id));
    const findingsAfterDelete = await db
      .select()
      .from(findings)
      .where(eq(findings.scanId, insertedScan.id));

    assert(
      scansAfterDelete.length === 0,
      `Expected cascade delete to remove scan, found ${scansAfterDelete.length}.`,
    );
    assert(
      findingsAfterDelete.length === 0,
      `Expected cascade delete to remove findings, found ${findingsAfterDelete.length}.`,
    );

    console.log("DB smoke test passed: insert, readback, and ON DELETE CASCADE cleanup verified.");
  } finally {
    if (createdUserId) {
      try {
        await db.delete(users).where(eq(users.id, createdUserId));
      } catch (cleanupError) {
        console.error("Failed to clean up smoke test user:", cleanupError);
      }
    }
    await pool.end();
  }
}

runSmokeTest().catch((error) => {
  console.error(error instanceof Error ? error.message : error);
  process.exitCode = 1;
});
