"use client";

export default function Error({ reset }: { error: Error; reset: () => void }) {
  return (
    <main className="grid min-h-screen place-items-center bg-background p-4 text-foreground">
      <div className="max-w-md rounded-lg border border-destructive/40 bg-card p-5">
        <h1 className="text-lg font-semibold text-destructive">
          Dashboard failed to load
        </h1>
        <p className="mt-2 text-sm text-muted-foreground">
          The local audit log could not load. Check the dashboard server logs,
          then retry.
        </p>
        <button
          className="mt-4 rounded-md border border-border px-3 py-2 font-mono text-xs uppercase hover:border-destructive"
          onClick={reset}
        >
          Retry
        </button>
      </div>
    </main>
  );
}
