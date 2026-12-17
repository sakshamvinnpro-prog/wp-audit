import { index, integer, pgEnum, pgTable, text, timestamp, uuid } from "drizzle-orm/pg-core";

export const scanStatusEnum = pgEnum("scan_status", ["queued", "running", "completed", "failed"]);

export const findingSeverityEnum = pgEnum("finding_severity", [
  "critical",
  "high",
  "medium",
  "low",
  "info",
]);

export const findingConfidenceEnum = pgEnum("finding_confidence", ["high", "medium", "low"]);

export const users = pgTable("users", {
  id: uuid("id").defaultRandom().primaryKey(),
  email: text("email").notNull().unique(),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
});

/**
 * Tracks plugin scan jobs and doubles as the PostgreSQL job queue
 * (workers claim queued rows via `SELECT ... FOR UPDATE SKIP LOCKED`).
 */
export const scans = pgTable(
  "scans",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    pluginName: text("plugin_name").notNull(),
    originalFilename: text("original_filename").notNull(),
    fileSha256: text("file_sha256").notNull(),
    status: scanStatusEnum("status").default("queued").notNull(),
    error: text("error"),
    attempts: integer("attempts").default(0).notNull(),
    runAfter: timestamp("run_after", { withTimezone: true }).defaultNow().notNull(),
    lockedAt: timestamp("locked_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    startedAt: timestamp("started_at", { withTimezone: true }),
    finishedAt: timestamp("finished_at", { withTimezone: true }),
  },
  (table) => [
    index("scans_status_run_after_idx").on(table.status, table.runAfter),
    index("scans_user_id_idx").on(table.userId),
  ],
);

export const findings = pgTable(
  "findings",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    scanId: uuid("scan_id")
      .notNull()
      .references(() => scans.id, { onDelete: "cascade" }),
    file: text("file").notNull(),
    line: integer("line").notNull(),
    severity: findingSeverityEnum("severity").notNull(),
    confidence: findingConfidenceEnum("confidence").notNull(),
    ruleIds: text("rule_ids").array().notNull(),
    message: text("message").notNull(),
    snippet: text("snippet").default("").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("findings_scan_id_idx").on(table.scanId)],
);

export type ScanStatus = (typeof scanStatusEnum.enumValues)[number];
export type FindingSeverity = (typeof findingSeverityEnum.enumValues)[number];
export type FindingConfidence = (typeof findingConfidenceEnum.enumValues)[number];

export type User = typeof users.$inferSelect;
export type NewUser = typeof users.$inferInsert;

export type Scan = typeof scans.$inferSelect;
export type NewScan = typeof scans.$inferInsert;

export type Finding = typeof findings.$inferSelect;
export type NewFinding = typeof findings.$inferInsert;
