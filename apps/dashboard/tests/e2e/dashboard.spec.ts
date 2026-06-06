import { expect, test } from "@playwright/test";

test("dashboard renders at desktop and mobile widths", async ({ page }) => {
  await page.goto("/");
  await expect(
    page.getByRole("heading", { name: "Boundary Audit Dashboard" }),
  ).toBeVisible();
  await expect(page.getByText("Sample audit feed")).toBeVisible();
  await expect(
    page.getByRole("cell", { name: "run_shell", exact: true }),
  ).toBeVisible();
});
