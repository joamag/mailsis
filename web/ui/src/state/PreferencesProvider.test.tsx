import { act, render, screen } from "@testing-library/react";
import { useLayoutEffect } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { endTransitions, fakeTransitions } from "../test/motion";
import { move } from "./motion";
import { SIDEBAR_KEY, VIEW_KEY } from "./preferences";
import { PreferencesProvider, usePreferences } from "./PreferencesProvider";
import { THEME_KEY } from "./theme";

const kept: { preferring?: ReturnType<typeof usePreferences> } = {};

/**
 * Shows the preferences, and keeps them for the test to act on.
 */
function Probe() {
    const preferring = usePreferences();
    useLayoutEffect(() => {
        kept.preferring = preferring;
    });
    return (
        <output>{`${preferring.view} ${preferring.sidebar} ${preferring.theme ?? "system"}`}</output>
    );
}

const renderProvider = () =>
    render(
        <PreferencesProvider>
            <Probe />
        </PreferencesProvider>,
    );

afterEach(endTransitions);

describe("PreferencesProvider", () => {
    it("holds the preferences kept from the last visit", () => {
        window.localStorage.setItem(VIEW_KEY, "list");
        renderProvider();

        expect(screen.getByRole("status")).toHaveTextContent(
            "list true system",
        );
    });

    it("changes the view and keeps it", () => {
        renderProvider();

        act(() => kept.preferring!.setView("focus"));

        expect(screen.getByRole("status")).toHaveTextContent("focus");
        expect(window.localStorage.getItem(VIEW_KEY)).toBe("focus");
    });

    it("draws a change made in a move as the transition draws it", () => {
        const started = fakeTransitions();
        renderProvider();

        act(() =>
            move(() => kept.preferring!.setView("focus"), { move: "view" }),
        );
        expect(screen.getByRole("status")).toHaveTextContent("split");

        act(() => started[0].draw());
        expect(screen.getByRole("status")).toHaveTextContent("focus");
    });

    it("shows and hides the sidebar and keeps it", () => {
        renderProvider();

        act(() => kept.preferring!.setSidebar(false));

        expect(screen.getByRole("status")).toHaveTextContent("split false");
        expect(window.localStorage.getItem(SIDEBAR_KEY)).toBe("0");
    });

    it("switches to the theme that doesn't show, and keeps it", () => {
        vi.stubGlobal("matchMedia", () => ({ matches: false }));
        renderProvider();

        act(() => kept.preferring!.toggleTheme());

        expect(screen.getByRole("status")).toHaveTextContent("dark");
        expect(document.documentElement).toHaveClass("dark");
        expect(window.localStorage.getItem(THEME_KEY)).toBe("dark");

        act(() => kept.preferring!.toggleTheme());

        expect(document.documentElement).toHaveClass("light");
    });

    it("is only read inside its provider", () => {
        expect(() => render(<Probe />)).toThrow(
            "usePreferences must be used inside a PreferencesProvider.",
        );
    });
});
