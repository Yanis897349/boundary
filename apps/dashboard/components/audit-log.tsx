import { Badge } from "@/components/ui/badge";
import { actions, type AuditAction, type AuditFeed } from "@/lib/audit-data";

const labels = { allow: "Allowed", deny: "Denied", warning: "Warnings" };
const colors = {
  allow: "border-emerald-300/20 bg-emerald-300/10 text-emerald-300",
  deny: "border-rose-300/20 bg-rose-300/10 text-rose-300",
  warning: "border-amber-300/20 bg-amber-300/10 text-amber-200",
};

function address(action?: AuditAction) {
  return action ? `/?action=${action}` : "/";
}

export function AuditLog({
  feed,
  filter,
}: {
  feed: AuditFeed;
  filter?: AuditAction;
}) {
  const events = feed.status === "ready" ? feed.events : [];
  const visible = filter
    ? events.filter((event) => event.action === filter)
    : events;
  return (
    <main className="mx-auto max-w-6xl px-4 py-8 sm:px-8 sm:py-14">
      <header className="mb-8 flex items-end justify-between gap-4">
        <div>
          <p className="mb-2 flex items-center gap-2 font-mono text-xs font-medium uppercase tracking-widest text-emerald-300">
            <span
              aria-hidden="true"
              className="h-3 w-3 rounded-sm border-2 border-current"
            />
            Boundary
          </p>
          <h1 className="text-3xl font-semibold tracking-tight sm:text-4xl">
            Audit log
          </h1>
          <p className="mt-2 text-sm text-muted-foreground">
            Up to 100 recent decisions, newest first. Times in UTC.
          </p>
        </div>
        <a
          href={address(filter)}
          className="rounded-md border border-border bg-card px-3 py-2 text-sm font-medium hover:bg-muted"
        >
          Refresh
        </a>
      </header>

      {feed.status !== "ready" ? (
        <div
          role="status"
          className="rounded-lg border border-border bg-card p-6 text-sm leading-6"
        >
          {feed.status === "missing" ? (
            <>
              No audit database yet. Run <code>./scripts/demo.sh</code> from the
              repository root and refresh.
            </>
          ) : (
            <>
              Could not read the audit database. Check{" "}
              <code>BOUNDARY_AUDIT_DB</code>, permissions and schema.
            </>
          )}
        </div>
      ) : (
        <>
          <nav
            aria-label="Filter decisions"
            className="mb-4 grid grid-cols-2 gap-1 min-[375px]:flex sm:gap-2"
          >
            {[undefined, ...actions].map((action) => {
              const count = action
                ? events.filter((event) => event.action === action).length
                : events.length;
              return (
                <a
                  key={action ?? "all"}
                  href={address(action)}
                  aria-current={filter === action ? "page" : undefined}
                  className="flex items-center justify-between gap-1.5 rounded-md border border-transparent px-2 py-2.5 text-xs font-medium text-muted-foreground hover:text-foreground aria-[current=page]:border-border aria-[current=page]:bg-muted aria-[current=page]:text-foreground sm:gap-2 sm:px-3 sm:text-sm"
                >
                  {action ? labels[action] : "All"}
                  <span className="font-mono text-xs tabular-nums">
                    {count}
                  </span>
                </a>
              );
            })}
          </nav>
          {visible.length === 0 ? (
            <p
              role="status"
              className="rounded-lg border border-border bg-card p-6 text-sm"
            >
              {filter
                ? "No matching decisions in the latest 100 events."
                : "No decisions recorded yet."}
            </p>
          ) : (
            <div className="overflow-hidden rounded-lg border border-border bg-card">
              <div
                aria-hidden="true"
                className="hidden grid-cols-[7rem_6rem_minmax(0,1fr)_minmax(0,1.7fr)] gap-x-4 border-b border-border bg-muted/40 px-5 py-3 text-xs font-medium text-muted-foreground md:grid"
              >
                <span>Time (UTC)</span>
                <span>Decision</span>
                <span>Tool / method</span>
                <span>Reason</span>
              </div>
              <ol aria-label="Audit events" className="divide-y divide-border">
                {visible.map((event) => {
                  const [date, time] = new Date(event.timestamp)
                    .toISOString()
                    .split("T");
                  return (
                    <li
                      key={event.id}
                      className="grid grid-cols-[auto_1fr] items-start gap-x-4 gap-y-3 p-4 sm:p-5 md:grid-cols-[7rem_6rem_minmax(0,1fr)_minmax(0,1.7fr)]"
                    >
                      <time
                        dateTime={event.timestamp}
                        className="flex flex-col font-mono text-xs tabular-nums"
                      >
                        <span className="text-sm">{time.slice(0, 8)}</span>
                        <span className="text-muted-foreground">{date}</span>
                      </time>
                      <Badge
                        variant="outline"
                        className={`w-fit justify-self-end md:justify-self-start ${colors[event.action]}`}
                      >
                        {event.action}
                      </Badge>
                      <div className="col-span-2 min-w-0 [overflow-wrap:anywhere] md:col-span-1">
                        <p className="font-mono text-sm font-semibold">
                          {event.tool}
                        </p>
                        <p className="mt-1 text-xs text-muted-foreground">
                          {event.server} · {event.method}
                        </p>
                      </div>
                      <div className="col-span-2 space-y-1 text-sm [overflow-wrap:anywhere] md:col-span-1">
                        <p>{event.reason}</p>
                        <p className="font-mono text-xs text-muted-foreground">
                          {event.rule}
                        </p>
                        {event.findings.length > 0 && (
                          <p className="pt-1 font-mono text-xs text-amber-200">
                            {event.findings.join(" · ")}
                          </p>
                        )}
                      </div>
                    </li>
                  );
                })}
              </ol>
            </div>
          )}
        </>
      )}
    </main>
  );
}
