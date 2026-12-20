import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The API is served by mailsis-web, which the development server hands it
// to, so that the interface is tried against a real mailbox.
const api = process.env.MAILSIS_WEB ?? "http://127.0.0.1:8080";

export default defineConfig({
    plugins: [react()],
    server: {
        proxy: {
            "/api": { target: api, changeOrigin: false },
        },
    },
    build: {
        // Current versions of Chrome, Edge, Safari and Firefox.
        target: ["chrome123", "edge123", "safari17.5", "firefox120"],
    },
    test: {
        restoreMocks: true,
        environment: "jsdom",
        include: ["src/**/*.test.{ts,tsx}"],
        setupFiles: ["./src/test/setup.ts"],
        coverage: {
            provider: "v8",
            // Listing the sources makes files without tests count as uncovered.
            include: ["src/**/*.{ts,tsx}"],
            exclude: [
                "src/main.tsx",
                "src/**/*.stories.tsx",
                "src/**/*.d.ts",
                "src/test/**",
            ],
            thresholds: {
                lines: 90,
                statements: 90,
                functions: 90,
                branches: 90,
            },
        },
    },
});
