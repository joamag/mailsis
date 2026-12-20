// Has to stay first: it fills in jsdom before React loads.
import "./jsdom";

import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, vi } from "vitest";

// What a test keeps in the storage of the browser or on the root of the page outlives it, so it is put back.
afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.useRealTimers();
    window.localStorage.clear();
    document.documentElement.className = "";
});
