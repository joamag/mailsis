import {
    createContext,
    useCallback,
    useContext,
    useEffect,
    useMemo,
    useState,
} from "react";
import type { ReactNode } from "react";

/**
 * How long a toast shows, in milliseconds.
 */
export const TOAST_TIME = 6000;

/**
 * A short word on what was just done, with the way to undo it where it can be.
 */
export type Toast = {
    text: string;
    undo?: () => void;
    /**
     * How long it shows, in milliseconds, when not the usual time.
     */
    time?: number;
};

type Toasting = {
    /**
     * The toast told last, with how many were told before it, which tells
     * one toast from the next even where they say the same.
     */
    toast?: Toast & { count: number };
    /**
     * Tells a toast, in place of any that shows.
     */
    tell: (toast: Toast) => void;
    dismiss: () => void;
};

const ToastContext = createContext<Toasting | null>(null);

type Props = {
    children: ReactNode;
};

/**
 * Holds the toast told last, which shows for six seconds, or for its own time.
 */
export function ToastProvider({ children }: Props) {
    const [toast, setToast] = useState<Toast & { count: number }>();

    useEffect(() => {
        if (!toast) return;
        const timer = window.setTimeout(
            () => setToast(undefined),
            toast.time ?? TOAST_TIME,
        );
        return () => window.clearTimeout(timer);
    }, [toast]);

    // Never change telling and dismissing, so that what depends on them
    // isn't done again each time a toast shows
    const tell = useCallback(
        (next: Toast) =>
            setToast((told) => ({
                ...next,
                count: (told?.count ?? 0) + 1,
            })),
        [],
    );
    const dismiss = useCallback(() => setToast(undefined), []);
    const toasting = useMemo<Toasting>(
        () => ({ toast, tell, dismiss }),
        [toast, tell, dismiss],
    );

    return <ToastContext value={toasting}>{children}</ToastContext>;
}

/**
 * The toast told last, and the ways to tell one and to dismiss it.
 */
export function useToast(): Toasting {
    const toasting = useContext(ToastContext);
    if (!toasting) {
        throw new Error("useToast must be used inside a ToastProvider.");
    }
    return toasting;
}
