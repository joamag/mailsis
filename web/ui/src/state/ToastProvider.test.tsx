import { act, render, screen } from "@testing-library/react";
import { useLayoutEffect } from "react";
import { describe, expect, it, vi } from "vitest";
import { TOAST_TIME, ToastProvider, useToast } from "./ToastProvider";

const kept: { toasting?: ReturnType<typeof useToast> } = {};

/**
 * Shows the toast, and keeps the provider for the test to act on.
 */
function Probe() {
    const toasting = useToast();
    useLayoutEffect(() => {
        kept.toasting = toasting;
    });
    const { toast } = toasting;
    return (
        <output>
            {toast ? `${toast.count} ${toast.text} ${!!toast.undo}` : "none"}
        </output>
    );
}

const renderProvider = () =>
    render(
        <ToastProvider>
            <Probe />
        </ToastProvider>,
    );

describe("ToastProvider", () => {
    it("tells a toast for six seconds", () => {
        vi.useFakeTimers();
        renderProvider();

        act(() => kept.toasting!.tell({ text: "Archived", undo: () => {} }));

        expect(screen.getByRole("status")).toHaveTextContent("1 Archived true");

        act(() => vi.advanceTimersByTime(TOAST_TIME - 1));
        expect(screen.getByRole("status")).toHaveTextContent("Archived");

        act(() => vi.advanceTimersByTime(1));
        expect(screen.getByRole("status")).toHaveTextContent("none");
    });

    it("tells a toast for its own time, when it has one", () => {
        vi.useFakeTimers();
        renderProvider();

        act(() => kept.toasting!.tell({ text: "Sent", time: 9000 }));
        act(() => vi.advanceTimersByTime(8999));

        expect(screen.getByRole("status")).toHaveTextContent("Sent");

        act(() => vi.advanceTimersByTime(1));
        expect(screen.getByRole("status")).toHaveTextContent("none");
    });

    it("tells a toast in place of the one that shows, for six seconds more", () => {
        vi.useFakeTimers();
        renderProvider();

        act(() => kept.toasting!.tell({ text: "Archived" }));
        act(() => vi.advanceTimersByTime(TOAST_TIME - 1000));
        act(() => kept.toasting!.tell({ text: "Archived" }));
        act(() => vi.advanceTimersByTime(TOAST_TIME - 1000));

        expect(screen.getByRole("status")).toHaveTextContent(
            "2 Archived false",
        );
    });

    it("dismisses the toast", () => {
        renderProvider();
        act(() => kept.toasting!.tell({ text: "Saved for later" }));

        act(() => kept.toasting!.dismiss());

        expect(screen.getByRole("status")).toHaveTextContent("none");
    });

    it("is only read inside its provider", () => {
        expect(() => render(<Probe />)).toThrow(
            "useToast must be used inside a ToastProvider.",
        );
    });
});
