import { applyTheme, loadTheme, saveTheme } from "./theme";
import type { Theme } from "./theme";

/**
 * The three ways the list and the open email stand.
 */
export type View = "list" | "split" | "focus";

/**
 * What the user chose, remembered between visits.
 */
export type Preferences = {
    view: View;
    /**
     * Whether the sidebar shows, in List and Split.
     */
    sidebar: boolean;
    /**
     * The theme chosen, or the one of the system until one is.
     */
    theme?: Theme;
};

export const VIEW_KEY = "mailsis.view";
export const SIDEBAR_KEY = "mailsis.sidebar";

/**
 * Reads a value kept in the storage of the browser, if it can be read.
 */
const read = (key: string) => {
    try {
        return window.localStorage.getItem(key);
    } catch {
        return null;
    }
};

/**
 * Keeps a value in the storage of the browser, where it can be kept.
 */
const write = (key: string, value: string) => {
    try {
        window.localStorage.setItem(key, value);
    } catch {
        // Still use the choice until the page closes, in a browser that keeps nothing.
    }
};

/**
 * Reads the preferences: Split and the sidebar at first.
 */
export function loadPreferences(): Preferences {
    const view = read(VIEW_KEY);
    return {
        view: view === "list" || view === "focus" ? view : "split",
        sidebar: read(SIDEBAR_KEY) !== "0",
        theme: loadTheme(),
    };
}

export type PreferencesAction =
    | { type: "view"; view: View }
    | { type: "sidebar"; on: boolean }
    | { type: "theme"; theme: Theme };

/**
 * The rules of the preferences: turning the sidebar on from Focus goes to
 * Split, as Focus always hides it.
 */
export function preferencesReducer(
    preferences: Preferences,
    action: PreferencesAction,
): Preferences {
    switch (action.type) {
        case "view":
            return { ...preferences, view: action.view };
        case "sidebar":
            return {
                ...preferences,
                sidebar: action.on,
                view:
                    action.on && preferences.view === "focus"
                        ? "split"
                        : preferences.view,
            };
        case "theme":
            return { ...preferences, theme: action.theme };
    }
}

/**
 * Keeps the preferences, and shows the theme.
 */
export function savePreferences(preferences: Preferences) {
    write(VIEW_KEY, preferences.view);
    write(SIDEBAR_KEY, preferences.sidebar ? "1" : "0");
    if (preferences.theme) saveTheme(preferences.theme);
    applyTheme(preferences.theme);
}
