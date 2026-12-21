import { vi } from "vitest";
import { skip } from "../state/motion";

/**
 * A view transition started, whose drawing and end the test runs.
 */
export type Started = {
    draw: () => void;
    end: () => Promise<void>;
    skipTransition: ReturnType<typeof vi.fn>;
};

const started: Started[] = [];

/**
 * Stands in for the view transitions of the browser, which jsdom lacks: it
 * keeps the ones started, and a test draws and ends them. Returns them.
 */
export function fakeTransitions() {
    const these: Started[] = [];
    document.startViewTransition = ((draw: () => void) => {
        let end: () => void = () => {};
        const finished = new Promise<void>((resolve) => (end = resolve));
        const transition = {
            draw,
            end: async () => {
                end();
                await finished;
                await Promise.resolve();
            },
            skipTransition: vi.fn(),
            ready: Promise.resolve(),
            updateCallbackDone: Promise.resolve(),
            finished,
        };
        these.push(transition);
        started.push(transition);
        return transition;
    }) as unknown as typeof document.startViewTransition;
    return these;
}

/**
 * Ends every transition started, with what it held drawn, and takes the
 * stand-in away, so that the next test starts with nothing moving.
 */
export async function endTransitions() {
    skip();
    for (const transition of started.splice(0)) await transition.end();
    Reflect.deleteProperty(document, "startViewTransition");
}
