import {
    createContext,
    useContext,
    useEffect,
    useMemo,
    useReducer,
} from "react";
import type { ReactNode } from "react";
import {
    loadPreferences,
    preferencesReducer,
    savePreferences,
} from "./preferences";
import type { Preferences, View } from "./preferences";
import { shownTheme } from "./theme";

type Preferring = Preferences & {
    setView: (view: View) => void;
    setSidebar: (on: boolean) => void;
    /**
     * Switches between the light and the dark theme.
     */
    toggleTheme: () => void;
};

const PreferencesContext = createContext<Preferring | null>(null);

type Props = {
    children: ReactNode;
};

/**
 * Holds the view, the sidebar and the theme the user chose, and keeps them.
 */
export function PreferencesProvider({ children }: Props) {
    const [preferences, dispatch] = useReducer(
        preferencesReducer,
        undefined,
        loadPreferences,
    );

    useEffect(() => savePreferences(preferences), [preferences]);

    const preferring = useMemo<Preferring>(
        () => ({
            ...preferences,
            setView: (view) => dispatch({ type: "view", view }),
            setSidebar: (on) => dispatch({ type: "sidebar", on }),
            toggleTheme: () =>
                dispatch({
                    type: "theme",
                    theme: shownTheme() === "dark" ? "light" : "dark",
                }),
        }),
        [preferences],
    );

    return (
        <PreferencesContext value={preferring}>{children}</PreferencesContext>
    );
}

/**
 * The view, the sidebar and the theme, and the ways to change them.
 */
export function usePreferences(): Preferring {
    const preferring = useContext(PreferencesContext);
    if (!preferring) {
        throw new Error(
            "usePreferences must be used inside a PreferencesProvider.",
        );
    }
    return preferring;
}
