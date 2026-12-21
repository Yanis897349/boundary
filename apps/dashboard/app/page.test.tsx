import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { AuditLog } from "@/components/audit-log";

describe("Audit log", () => {
  it("distinguishes a missing database, an unreadable database and a quiet log", () => {
    const { rerender } = render(<AuditLog feed={{ status: "missing" }} />);
    expect(screen.getByRole("status")).toHaveTextContent("./scripts/demo.sh");
    rerender(<AuditLog feed={{ status: "unavailable" }} />);
    expect(screen.getByRole("status")).toHaveTextContent("Could not read");
    rerender(<AuditLog feed={{ status: "ready", events: [] }} />);
    expect(screen.getByRole("status")).toHaveTextContent(
      "No decisions recorded",
    );
    expect(screen.queryByRole("listitem")).not.toBeInTheDocument();
  });
});
