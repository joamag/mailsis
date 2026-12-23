import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { Toast } from "./Toast";

describe("Toast", () => {
    it("tells what was done, to screen readers too", () => {
        render(<Toast text="Archived" undoLabel="Undo" />);

        expect(screen.getByRole("status")).toHaveTextContent("Archived");
        expect(screen.queryByRole("button")).not.toBeInTheDocument();
    });

    it("undoes what can be undone", () => {
        const onUndo = vi.fn();
        render(<Toast text="Archived" undoLabel="Undo" onUndo={onUndo} />);

        fireEvent.click(screen.getByRole("button", { name: "Undo" }));

        expect(onUndo).toHaveBeenCalledTimes(1);
    });
});
