import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Balloon } from "./Balloon";
import type { Mood } from "./Balloon";
import styles from "./Balloon.module.css";

describe("Balloon", () => {
    it("is hidden from screen readers, as it only decorates", () => {
        const { container } = render(<Balloon />);

        expect(container.querySelector("svg")).toHaveAttribute(
            "aria-hidden",
            "true",
        );
    });

    it("rests unless told otherwise", () => {
        const { container } = render(<Balloon />);

        expect(container.querySelector("svg")).toHaveClass(styles.rest);
    });

    it.each<Mood>(["shy", "peek", "sad", "glad", "asleep"])(
        "acts out its mood: %s",
        (mood) => {
            const { container } = render(<Balloon mood={mood} />);

            expect(container.querySelector("svg")).toHaveClass(styles[mood]);
        },
    );

    it("moves its pupils to where it looks", () => {
        const { container } = render(<Balloon gaze={{ x: 4, y: -2 }} />);

        const looks = container.querySelectorAll(`.${styles.look}`);
        expect(looks).toHaveLength(2);
        looks.forEach((look) =>
            expect(look).toHaveStyle({ transform: "translate(4px, -2px)" }),
        );
    });

    it("roars its burner only when told so", () => {
        const { container, rerender } = render(<Balloon />);

        expect(container.querySelector("svg")).not.toHaveClass(styles.roaring);

        rerender(<Balloon roaring />);

        expect(container.querySelector("svg")).toHaveClass(styles.roaring);
    });

    it("takes a letter in its basket when asked", () => {
        const { container, rerender } = render(<Balloon />);

        expect(container.querySelector("svg")).not.toHaveClass(styles.carrying);

        rerender(<Balloon carrying />);

        expect(container.querySelector("svg")).toHaveClass(styles.carrying);
    });

    it("draws itself as the mark of the logo", () => {
        const { container } = render(<Balloon mark />);

        expect(container.querySelector("svg")).toHaveClass(styles.mark);
    });

    it("clips its face with a clip of its own, so that two balloons never share one", () => {
        const { container } = render(
            <>
                <Balloon />
                <Balloon />
            </>,
        );

        const clips = [...container.querySelectorAll("clipPath")].map(
            (clip) => clip.id,
        );
        expect(clips).toHaveLength(2);
        expect(clips[0]).not.toBe(clips[1]);
        expect(clips[0]).toMatch(/^balloon[a-zA-Z0-9]+$/);
        expect(
            container.querySelector(`[clip-path="url(#${clips[0]})"]`),
        ).toBeInTheDocument();
    });
});
