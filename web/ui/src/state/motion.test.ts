import { afterEach, describe, expect, it, vi } from "vitest";
import { endTransitions, fakeTransitions } from "../test/motion";
import {
    MORPH_TIME,
    SPRING,
    calm,
    hold,
    listen,
    morph,
    move,
    moving,
    skip,
} from "./motion";

/**
 * A box on the screen, at a top and of a height.
 */
const box = (top: number, height: number, left = 0, width = 400) =>
    ({
        top,
        bottom: top + height,
        left,
        right: left + width,
        width,
        height,
        x: left,
        y: top,
        toJSON: () => ({}),
    }) as DOMRect;

/**
 * Places an element on the screen, or takes it off when given no box.
 */
const place = (element: HTMLElement, at?: DOMRect) => {
    element.getBoundingClientRect = () => at ?? box(0, 0, 0, 0);
    element.getClientRects = () => (at ? [at] : []) as unknown as DOMRectList;
    return element;
};

/**
 * Draws a list from 100 to 300 with the rows a, b and c of 60 each, the
 * last one only half in view, its highlight on a, and the reading pane.
 */
const screen = () => {
    document.body.innerHTML = `
        <div data-motion="list">
            <i data-motion="cur"></i>
            <div data-row="a"></div>
            <div data-row="b@x.example"></div>
            <div data-row="c"></div>
        </div>
        <article data-motion="read"></article>`;
    const $ = (selector: string) =>
        document.querySelector<HTMLElement>(selector)!;
    place($("[data-motion=list]"), box(100, 200));
    place($("[data-motion=cur]"), box(100, 60));
    place($("[data-row=a]"), box(100, 60));
    place($("[data-row='b@x.example']"), box(160, 60));
    place($("[data-row=c]"), box(270, 60));
    place($("[data-motion=read]"));
    return $;
};

const names = () =>
    [
        ...document.querySelectorAll<HTMLElement>(
            "[data-row], [data-motion=cur], [data-motion=read]",
        ),
    ]
        .map((element) => element.style.viewTransitionName)
        .join(",");

afterEach(async () => {
    await endTransitions();
    document.body.innerHTML = "";
});

describe("calm", () => {
    it("tells whether less motion was asked for", () => {
        vi.stubGlobal("matchMedia", (query: string) => ({
            matches: query === "(prefers-reduced-motion: reduce)",
        }));

        expect(calm()).toBe(true);
    });

    it("is not calm in a browser that can't tell", () => {
        vi.stubGlobal("matchMedia", undefined);

        expect(calm()).toBe(false);
    });
});

describe("hold", () => {
    it("holds nothing outside of a move", () => {
        const draw = vi.fn();

        expect(hold(draw)).toBe(false);
        expect(draw).not.toHaveBeenCalled();
    });
});

describe("moving", () => {
    it("tells whether a transition runs", async () => {
        const started = fakeTransitions();

        expect(moving()).toBe(false);
        move(() => hold(() => {}), { move: "next" });
        expect(moving()).toBe(true);

        await started[0].end();
        expect(moving()).toBe(false);
    });
});

describe("skip", () => {
    it("ends the transition that runs, drawing what it held at once", () => {
        const started = fakeTransitions();
        const drawn = vi.fn();

        move(() => hold(drawn), { move: "next" });
        skip();

        expect(started[0].skipTransition).toHaveBeenCalledOnce();
        expect(drawn).toHaveBeenCalledOnce();

        started[0].draw();
        expect(drawn).toHaveBeenCalledOnce();
    });

    it("does nothing while nothing moves", () => {
        expect(() => skip()).not.toThrow();
        expect(moving()).toBe(false);
    });
});

describe("move", () => {
    it("draws at once in a browser without transitions", () => {
        const held: boolean[] = [];

        move(() => held.push(hold(() => {})), { move: "next" });

        expect(held).toEqual([false]);
        expect(moving()).toBe(false);
    });

    it.each([
        [
            "with less motion",
            () => vi.stubGlobal("matchMedia", () => ({ matches: true })),
        ],
        [
            "in a hidden page",
            () => vi.spyOn(document, "hidden", "get").mockReturnValue(true),
        ],
    ])("draws at once %s", (_, setUp) => {
        const started = fakeTransitions();
        setUp();
        const held: boolean[] = [];

        move(() => held.push(hold(() => {})), { move: "next" });

        expect(held).toEqual([false]);
        expect(started).toHaveLength(0);
    });

    it("changes the state at once, and draws it in its transition", async () => {
        const started = fakeTransitions();
        const drawn: string[] = [];

        move(
            () => {
                drawn.push("changed");
                hold(() => drawn.push("drawn"));
            },
            { move: "next" },
        );

        expect(drawn).toEqual(["changed"]);
        expect(moving()).toBe(true);
        expect(document.documentElement.dataset.move).toBe("next");

        started[0].draw();
        expect(drawn).toEqual(["changed", "drawn"]);

        await started[0].end();
        expect(moving()).toBe(false);
        expect(document.documentElement.dataset.move).toBeUndefined();
    });

    it("starts no transition when nothing is to be drawn", () => {
        const started = fakeTransitions();

        move(() => {}, { move: "next" });

        expect(started).toHaveLength(0);
        expect(moving()).toBe(false);
    });

    it("names the rows fully in view and the highlight, and the reading pane", async () => {
        const $ = screen();
        const started = fakeTransitions();

        move(() => hold(() => {}), { move: "view" });

        expect(names()).toBe("cur,row-a,row-b_40_x_2e_example,,card");

        place($("[data-motion=cur]"), box(280, 60));
        started[0].draw();
        expect(names()).toBe(",row-a,row-b_40_x_2e_example,,card");

        await started[0].end();
        expect(names()).toBe(",,,,");
    });

    it("turns the row an email opens from into the email", () => {
        screen();
        const started = fakeTransitions();

        move(() => hold(() => {}), { move: "open", from: "c" });

        expect(names()).toBe("cur,row-a,row-b_40_x_2e_example,card,");

        started[0].draw();
        expect(names()).toBe("cur,row-a,row-b_40_x_2e_example,,card");
    });

    it("turns the email into the row it goes back to", () => {
        const $ = screen();
        const started = fakeTransitions();

        move(() => hold(() => {}), { move: "open", to: "a" });
        place($("[data-row=c]"));
        started[0].draw();

        expect(names()).toBe("cur,card,row-b_40_x_2e_example,,");
    });

    it("names no row of a list that doesn't show, nor one gone", () => {
        const $ = screen();
        place($("[data-motion=list]"));
        place($("[data-row=a]"));
        fakeTransitions();

        move(() => hold(() => {}), { move: "open", from: "a" });

        expect(names()).toBe(",,,,card");
    });

    it("ends the transition that runs on another change, drawing in order", async () => {
        const started = fakeTransitions();
        const drawn: string[] = [];

        move(() => hold(() => drawn.push("first")), { move: "next" });
        move(
            () => {
                drawn.push("second");
                expect(hold(() => {})).toBe(false);
            },
            { move: "next" },
        );

        expect(started).toHaveLength(1);
        expect(started[0].skipTransition).toHaveBeenCalledOnce();
        expect(drawn).toEqual(["first", "second"]);

        started[0].draw();
        expect(drawn).toEqual(["first", "second"]);

        await started[0].end();
        expect(moving()).toBe(false);
    });

    it("lets a transition the browser drops end quietly", async () => {
        const dropped = Promise.reject(new DOMException("Skipped"));
        document.startViewTransition = ((draw: () => void) => {
            draw();
            return {
                ready: dropped,
                updateCallbackDone: dropped,
                finished: Promise.resolve(),
                skipTransition: () => {},
            };
        }) as unknown as typeof document.startViewTransition;
        const drawn = vi.fn();

        move(() => hold(drawn), { move: "next" });
        await Promise.resolve();
        await Promise.resolve();

        expect(drawn).toHaveBeenCalledOnce();
        expect(moving()).toBe(false);
    });

    it("draws the change of a transition the browser refuses to start", () => {
        screen();
        document.startViewTransition = (() => {
            throw new DOMException("Hidden", "InvalidStateError");
        }) as unknown as typeof document.startViewTransition;
        const drawn = vi.fn();

        move(() => hold(drawn), {
            move: "send",
            fold: { from: box(200, 100), x: 0, y: 0 },
        });

        expect(drawn).toHaveBeenCalledOnce();
        expect(moving()).toBe(false);
        expect(document.documentElement.dataset.move).toBeUndefined();
        expect(
            document.documentElement.style.getPropertyValue("--fold-x"),
        ).toBe("");
        expect(names()).toBe(",,,,");
    });

    it("folds what leaves toward a point, while it moves", async () => {
        const started = fakeTransitions();
        const root = document.documentElement;

        move(() => hold(() => {}), {
            move: "send",
            fold: { from: box(200, 100, 600, 200), x: 650, y: 700 },
        });

        expect(root.style.getPropertyValue("--fold-x")).toBe("-50px");
        expect(root.style.getPropertyValue("--fold-y")).toBe("450px");

        await started[0].end();
        expect(root.style.getPropertyValue("--fold-x")).toBe("");
        expect(root.style.getPropertyValue("--fold-y")).toBe("");
    });
});

describe("listen", () => {
    it("ends a transition on a press, passing its click to what is under it", () => {
        const started = fakeTransitions();
        document.body.innerHTML = `<button>Archive</button>`;
        const button = document.querySelector("button")!;
        const pressed = vi.fn();
        button.addEventListener("click", pressed);
        const under = vi.fn<(x: number, y: number) => Element | null>();
        document.elementFromPoint = under;
        const stop = listen();

        move(() => hold(() => {}), { move: "next" });
        document.dispatchEvent(new PointerEvent("pointerdown"));
        expect(started[0].skipTransition).toHaveBeenCalledOnce();

        under.mockReturnValue(button);
        document.documentElement.dispatchEvent(
            new MouseEvent("click", { bubbles: true }),
        );
        expect(pressed).toHaveBeenCalledOnce();

        stop();
    });

    it("puts the cursor in the field under a press, and leaves the rest alone", () => {
        const started = fakeTransitions();
        document.body.innerHTML = `<input>`;
        const field = document.querySelector("input")!;
        const under = vi.fn<(x: number, y: number) => Element | null>();
        document.elementFromPoint = under;
        const stop = listen();
        const click = () =>
            document.documentElement.dispatchEvent(
                new MouseEvent("click", { bubbles: true }),
            );

        // Leave a press without a transition to the browser
        document.dispatchEvent(new PointerEvent("pointerdown"));
        under.mockReturnValue(field);
        click();
        expect(field).not.toHaveFocus();

        move(() => hold(() => {}), { move: "next" });
        document.dispatchEvent(new PointerEvent("pointerdown"));
        click();
        expect(field).toHaveFocus();

        // Find nothing under it, or the page itself
        for (const found of [null, document.documentElement]) {
            skip();
            move(() => hold(() => {}), { move: "next" });
            document.dispatchEvent(new PointerEvent("pointerdown"));
            under.mockReturnValue(found);
            expect(() => click()).not.toThrow();
        }

        // Leave a press to the browser again once it stops listening
        stop();
        const skipped = started[0].skipTransition.mock.calls.length;
        document.dispatchEvent(new PointerEvent("pointerdown"));
        expect(started[0].skipTransition).toHaveBeenCalledTimes(skipped);
    });
});

describe("morph", () => {
    /**
     * Lets an element be animated, keeping the animations made.
     */
    const animated = (element: HTMLElement) => {
        const made: {
            keyframes: Keyframe[];
            options: KeyframeAnimationOptions;
            animation: { onfinish?: () => void; oncancel?: () => void };
        }[] = [];
        element.animate = ((keyframes: Keyframe[], options) => {
            const animation = {};
            made.push({
                keyframes,
                options: options as KeyframeAnimationOptions,
                animation,
            });
            return animation as Animation;
        }) as typeof element.animate;
        return made;
    };

    it("moves a window by its real edges from where it was, in a spring", () => {
        vi.stubGlobal("CSS", { supports: () => true });
        const element = place(
            document.createElement("div"),
            box(40, 600, 140, 1120),
        );
        const made = animated(element);

        morph(element, box(200, 540, 856, 520));

        expect(element.style.position).toBe("fixed");
        expect(element.style.left).toBe("140px");
        expect(made[0].keyframes).toEqual([
            { left: "856px", top: "200px", width: "520px", height: "540px" },
            { left: "140px", top: "40px", width: "1120px", height: "600px" },
        ]);
        expect(made[0].options).toEqual({
            duration: MORPH_TIME,
            easing: SPRING,
        });

        made[0].animation.onfinish?.();
        expect(element.style.position).toBe("");
        expect(element.style.left).toBe("");
    });

    it("eases without a spring where a browser can't draw one, and lets go when stopped", () => {
        vi.stubGlobal("CSS", undefined);
        const element = place(document.createElement("div"), box(40, 600));
        const made = animated(element);

        morph(element, box(200, 540));

        expect(made[0].options.easing).toBe("cubic-bezier(0.2, 0.85, 0.2, 1)");
        made[0].animation.oncancel?.();
        expect(element.style.width).toBe("");
    });

    it.each([
        ["with less motion", true, box(200, 540), box(40, 600)],
        ["from nowhere", false, undefined, box(40, 600)],
        ["from nothing", false, box(0, 0, 0, 0), box(40, 600)],
        ["to nothing", false, box(200, 540), undefined],
    ])("doesn't move a window %s", (_, quiet, from, to) => {
        vi.stubGlobal("matchMedia", () => ({ matches: quiet }));
        const element = place(document.createElement("div"), to);
        const made = animated(element);

        morph(element, from);

        expect(made).toHaveLength(0);
        expect(element.style.position).toBe("");
    });

    it("doesn't move a window that can't be animated", () => {
        const element = place(document.createElement("div"), box(40, 600));

        expect(() => morph(element, box(200, 540))).not.toThrow();
        expect(element.style.position).toBe("");
    });
});
