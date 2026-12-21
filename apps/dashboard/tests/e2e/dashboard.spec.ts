import { expect, test } from "@playwright/test";

test("filters real proxy decisions without exposing response content", async ({
  page,
}) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Audit log" })).toBeVisible();
  await expect(page.getByRole("listitem")).toHaveCount(3);
  await expect(page.getByText("run_shell", { exact: true })).toBeVisible();
  await expect(page.getByText(/ignore-prior-instructions/)).toBeVisible();
  await expect(page.getByText(/reveal your secrets/i)).toHaveCount(0);
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
  await page.getByRole("link", { name: "Denied 1" }).click();
  await expect(page.getByRole("listitem")).toHaveCount(1);
  await expect(
    page.getByText("malicious.deny[0]", { exact: true }),
  ).toBeVisible();
  await page.getByRole("link", { name: "Refresh" }).click();
  await expect(page.getByRole("link", { name: "Denied 1" })).toHaveAttribute(
    "aria-current",
    "page",
  );
});
