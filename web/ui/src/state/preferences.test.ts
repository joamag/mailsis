import { describe, expect, it, vi } from "vitest";
import {
    SIDEBAR_KEY,
    VIEW_KEY,
    loadPreferences,
    preferencesReducer,
    savePreferences,
} from "./preferences";
import { THEME_KEY } from "./theme";

describe("loadPreferences", () => {
    it("starts on Split with the sidebar and the theme of the system", () => {
        expect(loadPreferences()).toEqual({
            view: "split",
            sidebar: true,
            theme: undefined,
        });
    });

    it("reads what the user chose", () => {
        window.localStorage.setItem(VIEW_KEY, "focus");
        window.localStorage.setItem(SIDEBAR_KEY, "0");
        window.localStorage.setItem(THEME_KEY, "dark");

        expect(loadPreferences()).toEqual({
            view: "focus",
            sidebar: false,
            theme: "dark",
        });
    });

    it("reads List", () => {
        window.localStorage.setItem(VIEW_KEY, "list");

        expect(loadPreferences().view).toBe("list");
    });

    it("ignores a view it doesn't know", () => {
        window.localStorage.setItem(VIEW_KEY, "grid");

        expect(loadPreferences().view).toBe("split");
    });

    it("starts as at first in a browser that keeps nothing", () => {
        vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
            throw new Error("denied");
        });

        expect(loadPreferences()).toEqual({
            view: "split",
            sidebar: true,
            theme: undefined,
        });
    });
});

describe("preferencesReducer", () => {
    const preferences = { view: "split" as const, sidebar: true };

    it("changes the view", () => {
        expect(
            preferencesReducer(preferences, { type: "view", view: "list" }),
        ).toEqual({ view: "list", sidebar: true });
    });

    it("hides the sidebar and keeps the view", () => {
        expect(
            preferencesReducer(
                { view: "focus", sidebar: true },
                { type: "sidebar", on: false },
            ),
        ).toEqual({ view: "focus", sidebar: false });
    });

    it("goes to Split when the sidebar is turned on from Focus", () => {
        expect(
            preferencesReducer(
                { view: "focus", sidebar: false },
                { type: "sidebar", on: true },
            ),
        ).toEqual({ view: "split", sidebar: true });
    });

    it("keeps List when the sidebar is turned on there", () => {
        expect(
            preferencesReducer(
                { view: "list", sidebar: false },
                { type: "sidebar", on: true },
            ).view,
        ).toBe("list");
    });

    it("chooses a theme", () => {
        expect(
            preferencesReducer(preferences, { type: "theme", theme: "dark" }),
        ).toEqual({ view: "split", sidebar: true, theme: "dark" });
    });
});

describe("savePreferences", () => {
    it("keeps the view, the sidebar and the theme, and shows the theme", () => {
        savePreferences({ view: "list", sidebar: false, theme: "dark" });

        expect(window.localStorage.getItem(VIEW_KEY)).toBe("list");
        expect(window.localStorage.getItem(SIDEBAR_KEY)).toBe("0");
        expect(window.localStorage.getItem(THEME_KEY)).toBe("dark");
        expect(document.documentElement).toHaveClass("dark");
    });

    it("keeps no theme until one is chosen, following the system", () => {
        savePreferences({ view: "split", sidebar: true });

        expect(window.localStorage.getItem(SIDEBAR_KEY)).toBe("1");
        expect(window.localStorage.getItem(THEME_KEY)).toBeNull();
        expect(document.documentElement.className).toBe("");
    });

    it("still shows the choice in a browser that keeps nothing", () => {
        vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
            throw new Error("denied");
        });

        expect(() =>
            savePreferences({ view: "list", sidebar: true, theme: "light" }),
        ).not.toThrow();
        expect(document.documentElement).toHaveClass("light");
    });
});
