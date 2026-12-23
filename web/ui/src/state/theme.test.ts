import { describe, expect, it, vi } from "vitest";
import {
    THEME_KEY,
    applyTheme,
    loadTheme,
    saveTheme,
    shownTheme,
} from "./theme";

describe("theme", () => {
    it("reads no theme until one is chosen", () => {
        expect(loadTheme()).toBeUndefined();
    });

    it("keeps the chosen theme", () => {
        saveTheme("dark");

        expect(window.localStorage.getItem(THEME_KEY)).toBe("dark");
        expect(loadTheme()).toBe("dark");
    });

    it("ignores a kept theme it doesn't know", () => {
        window.localStorage.setItem(THEME_KEY, "sepia");

        expect(loadTheme()).toBeUndefined();
    });

    it("reads no theme from a browser that keeps nothing", () => {
        vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
            throw new Error("denied");
        });

        expect(loadTheme()).toBeUndefined();
    });

    it("still shows a theme a browser can't keep", () => {
        vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
            throw new Error("denied");
        });

        expect(() => saveTheme("light")).not.toThrow();
    });

    it("shows a theme by a class on the root, and the system's without one", () => {
        applyTheme("dark");
        expect(document.documentElement).toHaveClass("dark");

        applyTheme("light");
        expect(document.documentElement).toHaveClass("light");
        expect(document.documentElement).not.toHaveClass("dark");

        applyTheme();
        expect(document.documentElement.className).toBe("");
    });

    it("tells which theme shows, chosen or of the system", () => {
        applyTheme("dark");
        expect(shownTheme()).toBe("dark");

        applyTheme("light");
        expect(shownTheme()).toBe("light");

        applyTheme();
        vi.stubGlobal("matchMedia", () => ({ matches: true }));
        expect(shownTheme()).toBe("dark");

        vi.stubGlobal("matchMedia", () => ({ matches: false }));
        expect(shownTheme()).toBe("light");
    });
});
