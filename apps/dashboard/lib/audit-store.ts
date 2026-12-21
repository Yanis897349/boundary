import { statSync } from "node:fs";
import { resolve } from "node:path";
import { DatabaseSync, type SQLOutputValue } from "node:sqlite";

import { type AuditEvent, type AuditFeed, isAction } from "./audit-data";

function parseEvent(row: Record<string, SQLOutputValue>): AuditEvent {
  const { id, ts, server, tool, method, action, rule, reason, findings_json } =
    row;
  if (
    typeof id !== "number" ||
    typeof ts !== "string" ||
    typeof server !== "string" ||
    typeof tool !== "string" ||
    typeof method !== "string" ||
    !isAction(action) ||
    typeof rule !== "string" ||
    typeof reason !== "string" ||
    typeof findings_json !== "string" ||
    !Number.isFinite(Date.parse(ts))
  ) {
    throw new Error("Invalid audit record");
  }

  const findings: unknown = JSON.parse(findings_json);
  if (!Array.isArray(findings)) throw new Error("Invalid audit findings");
  return {
    id,
    timestamp: ts,
    server,
    tool,
    method,
    action,
    rule,
    reason,
    findings: findings.map((finding) => {
      if (typeof finding?.rule !== "string") throw new Error("Invalid finding");
      return finding.rule;
    }),
  };
}

// The dashboard runs from apps/dashboard. Never send historical request or
// response columns to the renderer, even for databases created by older CLIs.
export function readAuditFeed(
  path = process.env.BOUNDARY_AUDIT_DB ||
    resolve(process.cwd(), "../../.boundary/audit.sqlite"),
): AuditFeed {
  try {
    if (!statSync(path, { throwIfNoEntry: false }))
      return { status: "missing" };
    const db = new DatabaseSync(path, { readOnly: true });
    try {
      const rows = db
        .prepare(
          `
        SELECT id, ts, server, tool, method, action, rule, reason, findings_json
        FROM audit_events ORDER BY id DESC LIMIT 100
      `,
        )
        .all();
      return { status: "ready", events: rows.map(parseEvent) };
    } finally {
      db.close();
    }
  } catch {
    return { status: "unavailable" };
  }
}
