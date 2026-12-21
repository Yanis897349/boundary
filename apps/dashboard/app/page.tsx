import { AuditLog } from "@/components/audit-log";
import { isAction } from "@/lib/audit-data";
import { readAuditFeed } from "@/lib/audit-store";

export const dynamic = "force-dynamic";

export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{ action?: string | string[] }>;
}) {
  const { action } = await searchParams;
  return (
    <AuditLog
      feed={readAuditFeed()}
      filter={isAction(action) ? action : undefined}
    />
  );
}
