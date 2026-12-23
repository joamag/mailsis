import { fireEvent, render } from "@testing-library/react";
import { useLayoutEffect } from "react";
import { describe, expect, it, vi } from "vitest";
import { typing, useKeys } from "./keys";
import type { Keys } from "./keys";

function Listening({ keys }: { keys: Keys }) {
    useKeys(keys);
    return (
        <>
            <input aria-label="Field" />
            <button type="button">Button</button>
            <div tabIndex={0}>Plain</div>
        </>
    );
}

/**
 * Presses J as it is drawn, as a key that comes between a drawing and its
 * effects, as the user can.
 */
function Pressing({ at }: { at: number }) {
    useLayoutEffect(() => {
        if (at > 1) fireEvent.keyDown(document.body, { key: "j" });
    }, [at]);
    return null;
}

describe("typing", () => {
    it.each([
        ["input", true],
        ["textarea", true],
        ["select", true],
        ["div", false],
    ])("tells whether a %s takes what is typed", (tag, expected) => {
        expect(typing(document.createElement(tag))).toBe(expected);
    });

    it("takes what is typed in a field that can be edited", () => {
        const element = document.createElement("div");
        Object.defineProperty(element, "isContentEditable", { value: true });

        expect(typing(element)).toBe(true);
    });

    it("takes nothing that is not an element", () => {
        expect(typing(null)).toBe(false);
        expect(typing(document)).toBe(false);
    });
});

describe("useKeys", () => {
    it("does what a key stands for, and keeps the browser from doing it too", () => {
        const j = vi.fn();
        render(<Listening keys={{ j }} />);

        const pressed = fireEvent.keyDown(document.body, { key: "j" });

        expect(j).toHaveBeenCalledTimes(1);
        expect(pressed).toBe(false);
    });

    it("leaves a key it doesn't know to the browser", () => {
        render(<Listening keys={{ j: vi.fn() }} />);

        expect(fireEvent.keyDown(document.body, { key: "x" })).toBe(true);
    });

    it("does nothing while typing in a field, except for Esc", () => {
        const j = vi.fn();
        const Escape = vi.fn();
        const { getByLabelText } = render(<Listening keys={{ j, Escape }} />);

        fireEvent.keyDown(getByLabelText("Field"), { key: "j" });
        fireEvent.keyDown(getByLabelText("Field"), { key: "Escape" });

        expect(j).not.toHaveBeenCalled();
        expect(Escape).toHaveBeenCalledTimes(1);
    });

    it.each(["ctrlKey", "metaKey", "altKey"])(
        "leaves a key pressed with %s to the browser",
        (modifier) => {
            const k = vi.fn();
            render(<Listening keys={{ k }} />);

            fireEvent.keyDown(document.body, { key: "k", [modifier]: true });

            expect(k).not.toHaveBeenCalled();
        },
    );

    it.each(["ctrlKey", "metaKey"])(
        "does what Ctrl or Cmd and a key stand for with %s, even while typing",
        (modifier) => {
            const k = vi.fn();
            const chord = vi.fn();
            const { getByLabelText } = render(
                <Listening keys={{ k, "Mod+k": chord }} />,
            );

            fireEvent.keyDown(document.body, { key: "K", [modifier]: true });
            fireEvent.keyDown(getByLabelText("Field"), {
                key: "k",
                [modifier]: true,
            });

            expect(chord).toHaveBeenCalledTimes(2);
            expect(k).not.toHaveBeenCalled();
        },
    );

    it("leaves Enter on a button, which it presses already", () => {
        const Enter = vi.fn();
        const { getByRole, getByText } = render(<Listening keys={{ Enter }} />);

        fireEvent.keyDown(getByRole("button"), { key: "Enter" });
        fireEvent.keyDown(getByText("Plain"), { key: "Enter" });

        expect(Enter).toHaveBeenCalledTimes(1);
    });

    it("leaves a key that something else already handled", () => {
        const j = vi.fn();
        render(<Listening keys={{ j }} />);
        const event = new KeyboardEvent("keydown", {
            key: "j",
            bubbles: true,
            cancelable: true,
        });
        event.preventDefault();

        document.body.dispatchEvent(event);

        expect(j).not.toHaveBeenCalled();
    });

    it("does what the keys stand for as they are drawn last", () => {
        const first = vi.fn();
        const second = vi.fn();
        const { rerender } = render(<Listening keys={{ j: first }} />);

        rerender(<Listening keys={{ j: second }} />);
        fireEvent.keyDown(document.body, { key: "j" });

        expect(first).not.toHaveBeenCalled();
        expect(second).toHaveBeenCalledTimes(1);
    });

    it("does what the keys stand for at once, before the effects of their drawing run", () => {
        const first = vi.fn();
        const second = vi.fn();
        const { rerender } = render(
            <>
                <Listening keys={{ j: first }} />
                <Pressing at={1} />
            </>,
        );

        rerender(
            <>
                <Listening keys={{ j: second }} />
                <Pressing at={2} />
            </>,
        );

        expect(first).not.toHaveBeenCalled();
        expect(second).toHaveBeenCalledTimes(1);
    });

    it("stops listening once it is gone", () => {
        const j = vi.fn();
        const { unmount } = render(<Listening keys={{ j }} />);

        unmount();
        fireEvent.keyDown(document.body, { key: "j" });

        expect(j).not.toHaveBeenCalled();
    });
});
