import { render } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { Courier, FLIGHT_TIME, pickupOf } from "./Courier";

/**
 * Lets elements be animated, keeping the animations made.
 */
const animations = () => {
    const made: {
        keyframes: Keyframe[];
        options: KeyframeAnimationOptions;
        animation: { onfinish: (() => void) | null; cancel: () => void };
    }[] = [];
    vi.spyOn(HTMLElement.prototype, "animate").mockImplementation(
        function (keyframes, options) {
            const animation = { onfinish: null, cancel: vi.fn() };
            made.push({
                keyframes: keyframes as Keyframe[],
                options: options as KeyframeAnimationOptions,
                animation,
            });
            return animation as unknown as Animation;
        },
    );
    return made;
};

describe("pickupOf", () => {
    it("picks the letter up under the middle of its window, away from the edges", () => {
        expect(pickupOf(800, 520, 1400)).toBe(1060);
        expect(pickupOf(1200, 520, 1400)).toBe(1250);
        expect(pickupOf(0, 60, 1400)).toBe(70);
    });
});

describe("Courier", () => {
    it("flies the balloon with its letter, and tells when it is gone", () => {
        HTMLElement.prototype.animate ??= () => ({}) as Animation;
        const made = animations();
        const onDone = vi.fn();
        vi.stubGlobal("innerWidth", 1400);
        const { container, unmount } = render(
            <Courier from={{ left: 800, width: 520 }} onDone={onDone} />,
        );

        const courier = container.firstChild as HTMLElement;
        expect(courier).toHaveAttribute("aria-hidden", "true");
        expect(courier.style.left).toBe("1012px");
        expect(made).toHaveLength(1);
        expect(made[0].options).toEqual({
            duration: FLIGHT_TIME,
            fill: "forwards",
        });
        expect(made[0].keyframes.at(-1)?.transform).toMatch(
            /^translate\(460px, /,
        );

        made[0].animation.onfinish?.();
        expect(onDone).toHaveBeenCalledOnce();

        unmount();
        expect(made[0].animation.cancel).toHaveBeenCalledOnce();
    });

    it("doesn't come with less motion", () => {
        const onDone = vi.fn();
        vi.stubGlobal("matchMedia", () => ({ matches: true }));
        HTMLElement.prototype.animate ??= () => ({}) as Animation;
        const made = animations();

        render(<Courier from={{ left: 0, width: 100 }} onDone={onDone} />);

        expect(made).toHaveLength(0);
        expect(onDone).toHaveBeenCalledOnce();
    });

    it("doesn't come where nothing can be animated", () => {
        const onDone = vi.fn();
        vi.restoreAllMocks();
        Reflect.deleteProperty(HTMLElement.prototype, "animate");

        render(<Courier from={{ left: 0, width: 100 }} onDone={onDone} />);

        expect(onDone).toHaveBeenCalledOnce();
    });
});
