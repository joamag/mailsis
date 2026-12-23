/**
 * A theme chosen by the user. Until one is chosen, the theme of the system is followed.
 */
export type Theme = "light" | "dark";

/**
 * Key under which the chosen theme is kept in the storage of the browser.
 */
export const THEME_KEY = "mailsis.theme";

/**
 * Reads the theme the user chose, if any.
 */
export function loadTheme(): Theme | undefined {
    try {
        const theme = window.localStorage.getItem(THEME_KEY);
        return theme === "light" || theme === "dark" ? theme : undefined;
    } catch {
        return undefined;
    }
}

/**
 * Keeps the theme the user chose.
 */
export function saveTheme(theme: Theme) {
    try {
        window.localStorage.setItem(THEME_KEY, theme);
    } catch {
        // Still show the theme until the page closes, in a browser that keeps nothing.
    }
}

/**
 * Shows a theme, by a class on the root of the page, or the theme of the
 * system when none is given.
 */
export function applyTheme(theme?: Theme) {
    const root = document.documentElement;
    root.classList.remove("light", "dark");
    if (theme) root.classList.add(theme);
}

/**
 * Tells which theme shows now, the chosen one or the one of the system.
 */
export function shownTheme(): Theme {
    const root = document.documentElement;
    if (root.classList.contains("dark")) return "dark";
    if (root.classList.contains("light")) return "light";
    return window.matchMedia?.("(prefers-color-scheme: dark)").matches
        ? "dark"
        : "light";
}
