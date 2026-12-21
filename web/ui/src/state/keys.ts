import { useEffect, useLayoutEffect, useRef } from "react";

/**
 * What each key does, by the key as the browser names it, or by `Mod+`
 * and the key for Ctrl or Cmd with it, such as `Mod+k`.
 */
export type Keys = Record<string, (event: KeyboardEvent) => void>;

/**
 * Tells whether a key was pressed while typing in a field, where single
 * keys type and do nothing else.
 */
export const typing = (target: EventTarget | null) =>
    target instanceof HTMLElement &&
    (target.isContentEditable ||
        /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName));

/**
 * Listens to the keys of the whole page while mounted. Single keys do
 * nothing while typing in a field, Ctrl or Cmd with a key do it there too,
 * and Enter does nothing on a button, which it presses already.
 */
export function useKeys(keys: Keys) {
    const latest = useRef(keys);

    // The keys of a drawing are known as it is drawn, as a key can come
    // before its effects run
    useLayoutEffect(() => {
        latest.current = keys;
    });

    useEffect(() => {
        const press = (event: KeyboardEvent) => {
            const chord = event.ctrlKey || event.metaKey;
            const name = chord ? `Mod+${event.key.toLowerCase()}` : event.key;
            const action = latest.current[name];
            if (!action || event.defaultPrevented) return;
            if (
                !chord &&
                event.key !== "Escape" &&
                (typing(event.target) || event.altKey)
            )
                return;
            if (
                event.key === "Enter" &&
                event.target instanceof HTMLElement &&
                event.target.closest("button, a")
            ) {
                return;
            }
            event.preventDefault();
            action(event);
        };
        document.addEventListener("keydown", press);
        return () => document.removeEventListener("keydown", press);
    }, []);
}
