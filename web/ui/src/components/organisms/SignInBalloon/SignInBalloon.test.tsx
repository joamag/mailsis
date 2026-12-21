import { act, fireEvent, render } from "@testing-library/react";
import { createRef } from "react";
import { describe, expect, it } from "vitest";
import balloonStyles from "../../atoms/Balloon/Balloon.module.css";
import { SignInBalloon } from "./SignInBalloon";
import type { SignInBalloonHandle } from "./SignInBalloon";
import styles from "./SignInBalloon.module.css";

/**
 * Gives the drawing of the balloon a size and a place, which jsdom has not.
 */
const place = (container: HTMLElement) => {
    const drawing = container.querySelector(`.${styles.balloon}`)!;
    drawing.getBoundingClientRect = () =>
        ({ left: 100, top: 100, width: 200, height: 200 }) as DOMRect;
};

const pupils = (container: HTMLElement) =>
    container.querySelector(`.${balloonStyles.look}`) as HTMLElement;

describe("SignInBalloon", () => {
    it("floats up as it arrives, its burner roaring, and then settles", () => {
        const { container } = render(<SignInBalloon />);
        const sky = container.firstChild as HTMLElement;
        const flight = sky.firstChild as HTMLElement;

        expect(sky).toHaveClass(styles.arriving);
        expect(container.querySelector("svg")).toHaveClass(
            balloonStyles.roaring,
        );

        // Don't take what ends inside it for its arrival
        fireEvent.animationEnd(container.querySelector("svg")!);
        expect(sky).toHaveClass(styles.arriving);

        fireEvent.animationEnd(flight);
        expect(sky).not.toHaveClass(styles.arriving);
        expect(container.querySelector("svg")).not.toHaveClass(
            balloonStyles.roaring,
        );
    });

    it("acts out its mood", () => {
        const { container } = render(<SignInBalloon mood="sad" />);

        expect(container.querySelector("svg")).toHaveClass(balloonStyles.sad);
    });

    it.each(["shy", "peek"] as const)(
        "holds still behind the cloud when %s",
        (mood) => {
            const { container } = render(<SignInBalloon mood={mood} />);

            expect(container.firstChild).toHaveClass(styles.still);
        },
    );

    it("looks at a point it is told of, at most as far as its eyes reach", () => {
        const ref = createRef<SignInBalloonHandle>();
        const { container } = render(<SignInBalloon ref={ref} />);
        place(container);

        act(() => ref.current!.lookAt({ x: 1200, y: 172 }));

        expect(pupils(container)).toHaveStyle({
            transform: "translate(8px, 0px)",
        });

        act(() => ref.current!.lookAt({ x: 200, y: 232 }));

        expect(pupils(container)).toHaveStyle({
            transform: "translate(0px, 4px)",
        });
    });

    it("doesn't look anywhere before it is laid out", () => {
        const ref = createRef<SignInBalloonHandle>();
        const { container } = render(<SignInBalloon ref={ref} />);

        act(() => ref.current!.lookAt({ x: 1200, y: 172 }));

        expect(pupils(container)).toHaveStyle({
            transform: "translate(0px, 0px)",
        });
    });

    it("follows the mouse, and not a finger", () => {
        const { container } = render(<SignInBalloon />);
        place(container);

        act(() => {
            window.dispatchEvent(
                Object.assign(
                    new MouseEvent("pointermove", { clientX: 0, clientY: 172 }),
                    {
                        pointerType: "touch",
                    },
                ),
            );
        });
        expect(pupils(container)).toHaveStyle({
            transform: "translate(0px, 0px)",
        });

        act(() => {
            window.dispatchEvent(
                Object.assign(
                    new MouseEvent("pointermove", { clientX: 0, clientY: 172 }),
                    {
                        pointerType: "mouse",
                    },
                ),
            );
        });
        expect(pupils(container)).toHaveStyle({
            transform: "translate(-8px, 0px)",
        });
    });

    it("stops following the mouse once it is gone", () => {
        const { container, unmount } = render(<SignInBalloon />);
        place(container);
        unmount();

        expect(() =>
            window.dispatchEvent(
                Object.assign(new MouseEvent("pointermove"), {
                    pointerType: "mouse",
                }),
            ),
        ).not.toThrow();
    });
});
