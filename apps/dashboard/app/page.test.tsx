import { render, screen } from "@testing-library/react";
import React from "react";
import { describe, expect, it } from "vitest";

import Page from "@/app/page";

describe("Page", () => {
  it("renders audit dashboard state with shadcn primitives", () => {
    render(<Page />);

    expect(screen.getByRole("heading", { name: "Boundary Audit Dashboard" })).toBeInTheDocument();
    expect(screen.getByText("Live Audit Feed")).toBeInTheDocument();
    expect(screen.getAllByText("deny").length).toBeGreaterThan(0);
    expect(screen.getByText("config-safety")).toBeInTheDocument();
  });
});
