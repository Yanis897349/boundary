// @vitest-environment node
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, beforeEach, expect, it } from "vitest";

import { readAuditFeed } from "./audit-store";

let dir: string;
let path: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "boundary-audit-"));
  path = join(dir, "audit.sqlite");
});

afterEach(() => rmSync(dir, { recursive: true, force: true }));

it("does not create missing files or show sample records on errors", () => {
  expect(readAuditFeed(path)).toEqual({ status: "missing" });
  expect(existsSync(path)).toBe(false);
  writeFileSync(path, "unreadable database");
  expect(readAuditFeed(path)).toEqual({ status: "unavailable" });
});

it("limits the feed before rendering and never returns historical payloads", () => {
  const db = new DatabaseSync(path);
  try {
    db.exec(`
      CREATE TABLE audit_events AS
      WITH RECURSIVE seq(id) AS (SELECT 1 UNION ALL SELECT id+1 FROM seq WHERE id < 101)
      SELECT id, '2026-03-01T04:05:06Z' AS ts, 'demo' AS server, 'report' AS tool,
        'tools/call' AS method, 'warning' AS action, 'demo.allow[0]' AS rule,
        'indicator' AS reason, '[{"rule":"env-file"}]' AS findings_json,
        'private request' AS request_json, 'private response' AS response_json
      FROM seq
    `);
  } finally {
    db.close();
  }

  const feed = readAuditFeed(path);
  if (feed.status !== "ready") throw new Error("expected audit records");
  expect(feed.events).toHaveLength(100);
  expect(feed.events[0]).toMatchObject({ id: 101, findings: ["env-file"] });
  expect(feed.events.at(-1)?.id).toBe(2);
  expect(JSON.stringify(feed)).not.toContain("private");
});
