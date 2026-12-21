import { defineConfig, devices } from "@playwright/test";

const baseURL = "http://127.0.0.1:3087";

export default defineConfig({
  testDir: "./tests/e2e",
  webServer: {
    command: "pnpm exec next dev --hostname 127.0.0.1 --port 3087",
    url: baseURL,
    reuseExistingServer: false,
  },
  use: { baseURL, trace: "retain-on-failure" },
  projects: [
    { name: "chromium-desktop", use: { ...devices["Desktop Chrome"] } },
    { name: "mobile-safari", use: { ...devices["iPhone 13"] } },
  ],
});
