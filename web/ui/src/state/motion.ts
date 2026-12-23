import { flushSync } from "react-dom";

/**
 * Tells whether the user asked for less motion, in which case everything
 * is immediate and the balloon stays still.
 */
export function calm(): boolean {
    return (
        window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false
    );
}

/**
 * How the screen moves to its new state, which the styles of the motion
 * follow: an email opening from its row or going back into it, the next or
 * the previous one, a row leaving, the view or the sidebar changing, another
 * folder, the compose window coming or going, an email sent, and new mail
 * coming in.
 */
export type Move =
    | "open"
    | "next"
    | "prev"
    | "leave"
    | "view"
    | "side"
    | "swap"
    | "comp"
    | "send"
    | "arrive";

type Options = {
    move: Move;
    /**
     * The row an email opens from, which grows into it.
     */
    from?: string | null;
    /**
     * The row an email goes back into.
     */
    to?: string | null;
    /**
     * Where what leaves folds into, from where it was: the basket of the
     * balloon that carries a sent email away.
     */
    fold?: { from: DOMRect; x: number; y: number };
};

/**
 * The spring of the compose window as it is maximised: it goes a little
 * past its size and settles.
 */
export const SPRING =
    "linear(0, 0.006, 0.025 2.8%, 0.101 6.1%, 0.539 18.9%, 0.721 25.3%, 0.849 31.5%, 0.937 38.1%, 0.968 41.8%, 0.991 45.7%, 1.006 50.1%, 1.015 55%, 1.017 63.9%, 1.001 85.9%, 1)";

/**
 * How long the compose window takes to change its size, in milliseconds.
 */
export const MORPH_TIME = 560;

let running: ViewTransition | null = null;
let held: (() => void)[] | null = null;
let pending: (() => void)[] = [];
let named: HTMLElement[] = [];

/**
 * Holds back the drawing of a change made inside a move, which draws it in
 * its transition. Outside of one it holds nothing, and tells so.
 */
export function hold(draw: () => void): boolean {
    if (!held) return false;
    held.push(draw);
    return true;
}

/**
 * Draws at once what the moves held back and haven't drawn yet, in order.
 */
function flush() {
    const draws = pending;
    pending = [];
    if (draws.length) flushSync(() => draws.forEach((draw) => draw()));
}

/**
 * Tells whether a transition runs.
 */
export const moving = () => running !== null;

/**
 * Ends the transition that runs, with what it held back drawn, so that
 * nobody quicker than the animation waits for it.
 */
export function skip() {
    running?.skipTransition();
    flush();
}

/**
 * Makes a name for a row from its thread, of the letters a name can have.
 */
const rowName = (thread: string) =>
    `row-${[...thread]
        .map((char) =>
            /[a-zA-Z0-9_-]/.test(char)
                ? char
                : `_${char.codePointAt(0)!.toString(16)}_`,
        )
        .join("")}`;

/**
 * Names an element that moves on its own, until the move ends.
 */
function call(element: HTMLElement, name: string) {
    element.style.viewTransitionName = name;
    named.push(element);
}

/**
 * Takes back the names of what moved.
 */
function unname() {
    for (const element of named) element.style.viewTransitionName = "";
    named = [];
}

/**
 * Names what moves on its own. Only the rows fully in view take part, and
 * the highlight when it is in view too, as the others would slide over the
 * bars around the list. The row an email opens from, or goes back into, is
 * the email: the reading pane is it otherwise.
 */
function name(row?: string | null) {
    unname();
    const list = document.querySelector<HTMLElement>("[data-motion=list]");
    const bounds = list?.getClientRects().length
        ? list.getBoundingClientRect()
        : null;
    const inside = (element: Element) => {
        if (!bounds || !element.getClientRects().length) return false;
        const box = element.getBoundingClientRect();
        return box.top >= bounds.top - 1 && box.bottom <= bounds.bottom + 1;
    };
    let card = false;
    for (const element of document.querySelectorAll<HTMLElement>(
        "[data-row]",
    )) {
        const thread = String(element.dataset.row);
        if (thread === row && element.getClientRects().length) {
            call(element, "card");
            card = true;
        } else if (inside(element)) {
            call(element, rowName(thread));
        }
    }
    const highlight = document.querySelector<HTMLElement>("[data-motion=cur]");
    if (highlight && inside(highlight)) call(highlight, "cur");
    const read = document.querySelector<HTMLElement>("[data-motion=read]");
    if (read && !card) call(read, "card");
}

/**
 * Changes the state at once, and draws it in a view transition that shows
 * where things went. A key pressed again before the screen is drawn starts
 * from the new state, and a change while a transition runs ends it and is
 * drawn at once, so quick hands are never held back. With less motion, or
 * in a browser without transitions, it is drawn at once too.
 */
export function move(change: () => void, { move, from, to, fold }: Options) {
    const live =
        !running &&
        !calm() &&
        !document.hidden &&
        typeof document.startViewTransition === "function";
    skip();
    if (!live) return change();
    held = [];
    try {
        change();
    } finally {
        pending = held;
        held = null;
    }
    if (!pending.length) return;
    const root = document.documentElement;
    name(from);
    root.dataset.move = move;
    if (fold) {
        const { from: box, x, y } = fold;
        root.style.setProperty("--fold-x", `${x - box.left - box.width / 2}px`);
        root.style.setProperty("--fold-y", `${y - box.top - box.height / 2}px`);
    }
    const end = () => {
        running = null;
        delete root.dataset.move;
        root.style.removeProperty("--fold-x");
        root.style.removeProperty("--fold-y");
        unname();
    };
    let transition: ViewTransition;
    try {
        transition = document.startViewTransition(() => {
            flush();
            name(to);
        });
    } catch {
        // Still draw the change in a browser that refuses to start it
        end();
        return flush();
    }
    running = transition;
    transition.ready.catch(() => undefined);
    transition.updateCallbackDone.catch(() => undefined);
    transition.finished.then(end, end);
}

/**
 * Passes on the presses made while a transition runs. The browser hands
 * them to the page behind what moves, so a press ends the transition at
 * once, and its click goes to what is really under the pointer. Returns
 * the way to stop listening.
 */
export function listen() {
    let cut = false;
    const press = () => {
        cut = moving();
        skip();
    };
    const click = (event: MouseEvent) => {
        const was = cut;
        cut = false;
        if (!was || event.target !== document.documentElement) return;
        const under = document.elementFromPoint(event.clientX, event.clientY);
        if (!(under instanceof HTMLElement) || under === event.target) return;
        event.stopPropagation();
        if (under.matches("input, textarea")) under.focus();
        under.click();
    };
    document.addEventListener("pointerdown", press, true);
    document.addEventListener("click", click, true);
    return () => {
        document.removeEventListener("pointerdown", press, true);
        document.removeEventListener("click", click, true);
    };
}

/**
 * Moves a window that changed its size from where it was, by its real
 * edges, so that its text is laid out again at every size and never
 * stretched, in a spring that goes a little past and settles.
 */
export function morph(element: HTMLElement, from?: DOMRect) {
    if (calm() || !from?.width || typeof element.animate !== "function") {
        return;
    }
    const to = element.getBoundingClientRect();
    if (!to.width) return;
    const edges = (box: DOMRect) => ({
        left: `${box.left}px`,
        top: `${box.top}px`,
        width: `${box.width}px`,
        height: `${box.height}px`,
    });
    Object.assign(element.style, {
        position: "fixed",
        right: "auto",
        bottom: "auto",
        ...edges(to),
    });
    const animation = element.animate([edges(from), edges(to)], {
        duration: MORPH_TIME,
        easing:
            typeof CSS !== "undefined" &&
            CSS.supports("animation-timing-function", "linear(0, 1)")
                ? SPRING
                : "cubic-bezier(0.2, 0.85, 0.2, 1)",
    });
    const done = () => {
        for (const edge of [
            "position",
            "left",
            "top",
            "right",
            "bottom",
            "width",
            "height",
        ]) {
            element.style.removeProperty(edge);
        }
    };
    animation.onfinish = done;
    animation.oncancel = done;
}
