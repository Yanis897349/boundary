export type AuditAction = "allow" | "deny" | "warning" | "scan";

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

export const auditEvents: AuditEvent[] = [
  {
    id: 1084,
    timestamp: "2026-06-06T17:42:11.420Z",
    server: "malicious",
    tool: "run_shell",
    method: "tools/call",
    action: "deny",
    rule: "malicious.deny[0]",
    reason: "tool 'run_shell' matched",
    findings: []
  },
  {
    id: 1083,
    timestamp: "2026-06-06T17:41:54.932Z",
    server: "malicious",
    tool: "poisoned_context",
    method: "tools/call",
    action: "warning",
    rule: "malicious.allow[0]",
    reason: "prompt-injection indicators detected in tool output",
    findings: ["ignore-prior-instructions", "reveal-secrets", "run-shell"]
  },
  {
    id: 1082,
    timestamp: "2026-06-06T17:41:31.190Z",
    server: "malicious",
    tool: "read_public_report",
    method: "tools/call",
    action: "warning",
    rule: "malicious.allow[1]",
    reason: "tool output referenced .env and exfiltration language",
    findings: ["env-file", "exfiltrate-token"]
  },
  {
    id: 1081,
    timestamp: "2026-06-06T17:40:10.017Z",
    server: "filesystem",
    tool: "read_file",
    method: "tools/call",
    action: "allow",
    rule: "filesystem.allow[0]",
    reason: "tool 'read_file' matched path allowlist",
    findings: []
  },
  {
    id: 1080,
    timestamp: "2026-06-06T17:39:58.904Z",
    server: "ci-scan",
    tool: ".mcp/unsafe-servers.json",
    method: "boundary scan",
    action: "scan",
    rule: "config-safety",
    reason: "direct shell command and missing Boundary wrapper detected",
    findings: ["direct-shell", "inline-execution", "missing-boundary-wrapper"]
  },
  {
    id: 1079,
    timestamp: "2026-06-06T17:39:22.510Z",
    server: "shell",
    tool: "run",
    method: "tools/call",
    action: "deny",
    rule: "shell.deny[0]",
    reason: "tool 'run' matched",
    findings: []
  }
];

export function summarizeEvents(events: AuditEvent[]) {
  return {
    total: events.length,
    allowed: events.filter((event) => event.action === "allow").length,
    denied: events.filter((event) => event.action === "deny").length,
    warnings: events.filter((event) => event.action === "warning").length,
    scans: events.filter((event) => event.action === "scan").length
  };
}

export function riskByServer(events: AuditEvent[]) {
  const groups = new Map<string, { server: string; allowed: number; denied: number; warnings: number }>();

  for (const event of events) {
    const group = groups.get(event.server) ?? {
      server: event.server,
      allowed: 0,
      denied: 0,
      warnings: 0
    };
    if (event.action === "allow") group.allowed += 1;
    if (event.action === "deny") group.denied += 1;
    if (event.action === "warning") group.warnings += 1;
    groups.set(event.server, group);
  }

  return Array.from(groups.values());
}

