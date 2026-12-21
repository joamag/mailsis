import { act, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { NARROW_QUERY, useNarrow } from "./narrow";

function Probe() {
    return <output>{String(useNarrow())}</output>;
}

/**
 * Stands in for a query of the window, which can be told to change.
 */
const fakeQuery = (matches: boolean) => {
    const listeners = new Set<() => void>();
    const query = {
        matches,
        addEventListener: (_: string, listener: () => void) =>
            listeners.add(listener),
        removeEventListener: (_: string, listener: () => void) =>
            listeners.delete(listener),
        change: (next: boolean) => {
            query.matches = next;
            listeners.forEach((listener) => listener());
        },
        listeners,
    };
    return query;
};

describe("useNarrow", () => {
    it("tells whether the window is as narrow as a phone, as it changes", () => {
        const query = fakeQuery(false);
        const matchMedia = vi.fn(() => query);
        vi.stubGlobal("matchMedia", matchMedia);
        const { unmount } = render(<Probe />);

        expect(screen.getByRole("status")).toHaveTextContent("false");
        expect(matchMedia).toHaveBeenCalledWith(NARROW_QUERY);

        act(() => query.change(true));

        expect(screen.getByRole("status")).toHaveTextContent("true");

        unmount();

        expect(query.listeners.size).toBe(0);
    });

    it("is wide in a browser that can't tell", () => {
        vi.stubGlobal("matchMedia", undefined);
        render(<Probe />);

        expect(screen.getByRole("status")).toHaveTextContent("false");
    });
});
