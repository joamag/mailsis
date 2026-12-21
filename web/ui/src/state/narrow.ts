import { useSyncExternalStore } from "react";

/**
 * Windows this narrow or narrower are phones: one column at a time.
 */
export const NARROW_QUERY = "(max-width: 820px)";

const subscribe = (change: () => void) => {
    const query = window.matchMedia?.(NARROW_QUERY);
    query?.addEventListener("change", change);
    return () => query?.removeEventListener("change", change);
};

const snapshot = () => window.matchMedia?.(NARROW_QUERY).matches ?? false;

/**
 * Tells whether the window is as narrow as a phone, as it changes.
 */
export function useNarrow(): boolean {
    return useSyncExternalStore(subscribe, snapshot);
}
