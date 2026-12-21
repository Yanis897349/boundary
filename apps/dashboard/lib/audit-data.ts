export const actions = ["allow", "deny", "warning"] as const;
export type AuditAction = (typeof actions)[number];

export type AuditEvent = {
  id: number;
  timestamp: string;
  server: string;
  tool: string;
  method: string;
  action: AuditAction;
  rule: string;
  reason: string;
  findings: string[];
};

export type AuditFeed =
  | { status: "ready"; events: AuditEvent[] }
  | { status: "missing" | "unavailable" };

export function isAction(value: unknown): value is AuditAction {
  return actions.some((action) => action === value);
}
