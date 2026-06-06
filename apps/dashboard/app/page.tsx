import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { auditEvents, summarizeEvents } from "@/lib/audit-data";

export default function Page() {
  const summary = summarizeEvents(auditEvents);
  const stats = [
    { label: "Allowed", value: summary.allowed, className: "text-allow" },
    { label: "Denied", value: summary.denied, className: "text-destructive" },
    { label: "Warnings", value: summary.warnings, className: "text-warning" },
    { label: "Scans", value: summary.scans, className: "text-scan" }
  ];

  return (
    <main className="min-h-screen bg-background text-foreground">
      <div className="mx-auto max-w-7xl space-y-6 px-4 py-6 sm:px-6 lg:px-8">
        <div className="flex flex-col gap-3">
          <Badge variant="outline" className="w-fit border-border text-muted-foreground">
            Local MCP Firewall
          </Badge>
          <div className="space-y-2">
            <h1 className="text-3xl font-semibold tracking-normal sm:text-4xl">Boundary Audit Dashboard</h1>
            <p className="max-w-3xl text-sm leading-6 text-muted-foreground sm:text-base">
              Tool calls, matched policies, denied shell execution, prompt-injection findings, and MCP config scan results.
            </p>
          </div>
        </div>

        <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {stats.map((stat) => (
            <Card key={stat.label}>
              <CardHeader className="pb-2">
                <CardDescription>{stat.label}</CardDescription>
              </CardHeader>
              <CardContent>
                <div className={`font-mono text-3xl ${stat.className}`}>{stat.value}</div>
              </CardContent>
            </Card>
          ))}
        </section>

        <section className="grid gap-6 lg:grid-cols-[1fr_320px]">
          <Card>
            <CardHeader>
              <CardTitle>Live Audit Feed</CardTitle>
              <CardDescription>Recent Boundary decisions from the local audit store.</CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>ID</TableHead>
                    <TableHead>Server</TableHead>
                    <TableHead>Tool</TableHead>
                    <TableHead>Action</TableHead>
                    <TableHead className="hidden md:table-cell">Rule</TableHead>
                    <TableHead className="hidden lg:table-cell">Reason</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {auditEvents.map((event) => (
                    <TableRow key={event.id}>
                      <TableCell className="font-mono text-muted-foreground">#{event.id}</TableCell>
                      <TableCell className="font-medium">{event.server}</TableCell>
                      <TableCell className="font-mono text-xs">{event.tool}</TableCell>
                      <TableCell>
                        <Badge
                          variant={event.action === "deny" ? "destructive" : "outline"}
                          className={
                            event.action === "allow"
                              ? "border-allow text-allow"
                              : event.action === "warning"
                                ? "border-warning text-warning"
                                : event.action === "scan"
                                  ? "border-scan text-scan"
                                  : undefined
                          }
                        >
                          {event.action}
                        </Badge>
                      </TableCell>
                      <TableCell className="hidden font-mono text-xs text-muted-foreground md:table-cell">
                        {event.rule}
                      </TableCell>
                      <TableCell className="hidden max-w-[360px] text-muted-foreground lg:table-cell">
                        <span className="line-clamp-2">{event.reason}</span>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Policy Posture</CardTitle>
              <CardDescription>Current sample policy defaults.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {[
                ["Default", "deny", "text-destructive"],
                ["Filesystem", "read-only", "text-allow"],
                ["Shell", "blocked", "text-destructive"],
                ["Prompt Injection", "flag", "text-warning"]
              ].map(([label, value, className]) => (
                <div key={label} className="flex items-center justify-between rounded-md border border-border px-3 py-2">
                  <span className="text-sm text-muted-foreground">{label}</span>
                  <span className={`font-mono text-xs uppercase ${className}`}>{value}</span>
                </div>
              ))}
            </CardContent>
          </Card>
        </section>
      </div>
    </main>
  );
}
