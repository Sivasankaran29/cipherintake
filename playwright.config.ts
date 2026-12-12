import { defineConfig, devices } from "@playwright/test";

// Override with E2E_PORT when something else already uses port 3000.
const port = process.env.E2E_PORT || "3000";
const origin = `http://127.0.0.1:${port}`;

export default defineConfig({
  testDir: "./tests/e2e",
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: 0,
  workers: 1,
  reporter: "list",
  timeout: 90000,
  use: {
    baseURL: origin,
    trace: "on-first-retry",
    viewport: { width: 1280, height: 800 },
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
  webServer: {
    command: `npm run start -- -p ${port} -H 127.0.0.1`,
    url: `${origin}/api/health`,
    // Never attach to a server that is already running: it may be a dev server.
    reuseExistingServer: false,
    timeout: 120000,
    env: {
      APP_ORIGIN: origin,
      DEMO_MODE: "true",
      DATABASE_DRIVER: "sqlite",
      SQLITE_PATH: "./data/cipherintake-e2e.db",
      STORAGE_DRIVER: "local",
      LOCAL_STORAGE_DIR: "./data/blobs-e2e",
    },
  },
});
