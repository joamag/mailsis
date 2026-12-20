/**
 * Tells whether the user asked for less motion, in which case everything
 * is immediate and the balloon stays still.
 */
export function calm(): boolean {
    return (
        window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false
    );
}
