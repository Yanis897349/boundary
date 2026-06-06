import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { auditEvents, summarizeEvents } from "@/lib/audit-data";

export default function Page() {
  const summary = summarizeEvents(auditEvents);
  const stats = [
    { label: "Allowed", value: summary.allowed },
    { label: "Denied", value: summary.denied },
    { label: "Warnings", value: summary.warnings },
    { label: "Scans", value: summary.scans },
  ];
  const posture = [
    ["Default", "deny"],
    ["Filesystem", "read-only"],
    ["Shell", "blocked"],
    ["Prompt Injection", "flag"],
  ];

  return (
    <main className="min-h-screen bg-background text-foreground">
      <div className="mx-auto max-w-7xl space-y-6 px-4 py-6 sm:px-6 lg:px-8">
        <div className="flex flex-col gap-3">
          <div className="space-y-2">
            <h1 className="text-3xl font-semibold tracking-normal sm:text-4xl">
              Boundary Audit Dashboard
            </h1>
            <p className="max-w-3xl text-sm leading-6 text-muted-foreground sm:text-base">
              Tool calls, matched policies, denied shell execution,
              prompt-injection findings, and MCP config scan results.
            </p>
          </div>
        </div>

        <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {stats.map((stat) => (
            <Card key={stat.label}>
              <CardHeader>
                <CardDescription>{stat.label}</CardDescription>
              </CardHeader>
              <CardContent>
                <p>{stat.value}</p>
              </CardContent>
            </Card>
          ))}
        </section>

        <section className="grid gap-6 lg:grid-cols-[1fr_320px]">
          <Card>
            <CardHeader>
              <CardTitle>Sample audit feed</CardTitle>
              <CardDescription>
                Representative Boundary decisions for the local demo.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>ID</TableHead>
                    <TableHead>Server</TableHead>
                    <TableHead>Tool</TableHead>
                    <TableHead>Action</TableHead>
                    <TableHead>Rule</TableHead>
                    <TableHead>Reason</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {auditEvents.map((event) => (
                    <TableRow key={event.id}>
                      <TableCell>#{event.id}</TableCell>
                      <TableCell>{event.server}</TableCell>
                      <TableCell>{event.tool}</TableCell>
                      <TableCell>
                        <Badge variant={badgeVariant(event.action)}>
                          {event.action}
                        </Badge>
                      </TableCell>
                      <TableCell>{event.rule}</TableCell>
                      <TableCell>{event.reason}</TableCell>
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
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Control</TableHead>
                    <TableHead>Mode</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {posture.map(([label, value]) => (
                    <TableRow key={label}>
                      <TableCell>{label}</TableCell>
                      <TableCell>
                        <Badge variant="secondary">{value}</Badge>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </section>
      </div>
    </main>
  );
}

function badgeVariant(action: string) {
  if (action === "deny") {
    return "destructive";
  }

  if (action === "allow") {
    return "outline";
  }

  return "secondary";
}
