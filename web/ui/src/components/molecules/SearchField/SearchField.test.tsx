import { fireEvent, render, screen } from "@testing-library/react";
import { createRef } from "react";
import { describe, expect, it, vi } from "vitest";
import { SearchField } from "./SearchField";

describe("SearchField", () => {
    it("is a search named for screen readers, with its key", () => {
        render(
            <SearchField
                value=""
                label="Search mail"
                placeholder="Search mail"
                onChange={() => {}}
                onClear={() => {}}
            />,
        );

        expect(
            screen.getByRole("searchbox", { name: "Search mail" }),
        ).toBeInTheDocument();
        expect(screen.getByText("/")).toBeInTheDocument();
    });

    it("reports what is typed", () => {
        const onChange = vi.fn();
        render(
            <SearchField
                value=""
                label="Search mail"
                placeholder=""
                onChange={onChange}
                onClear={() => {}}
            />,
        );

        fireEvent.change(screen.getByRole("searchbox"), {
            target: { value: "sea" },
        });

        expect(onChange).toHaveBeenCalledWith("sea");
    });

    it("clears and lets go of the cursor on Esc, and nothing else hears it", () => {
        const onClear = vi.fn();
        const outside = vi.fn();
        document.addEventListener("keydown", outside);
        render(
            <SearchField
                value="sea"
                label="Search mail"
                placeholder=""
                onChange={() => {}}
                onClear={onClear}
            />,
        );
        const field = screen.getByRole("searchbox");
        field.focus();

        fireEvent.keyDown(field, { key: "Escape" });
        fireEvent.keyDown(field, { key: "a" });

        expect(onClear).toHaveBeenCalledTimes(1);
        expect(field).not.toHaveFocus();
        expect(outside).toHaveBeenCalledTimes(1);
        document.removeEventListener("keydown", outside);
    });

    it("hands out its input element", () => {
        const ref = createRef<HTMLInputElement>();
        render(
            <SearchField
                ref={ref}
                value=""
                label="Search mail"
                placeholder=""
                onChange={() => {}}
                onClear={() => {}}
            />,
        );

        expect(ref.current).toBe(screen.getByRole("searchbox"));
    });
});
