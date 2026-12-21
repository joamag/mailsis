// Keep it first: it fills in jsdom before React loads.
import "./jsdom";

import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, vi } from "vitest";

// Put back what a test keeps in the storage of the browser or on the root of the page, which outlives it.
afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.useRealTimers();
    window.localStorage.clear();
    document.documentElement.className = "";
});
