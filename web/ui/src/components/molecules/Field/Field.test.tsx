import { fireEvent, render, screen } from "@testing-library/react";
import { createRef } from "react";
import { describe, expect, it, vi } from "vitest";
import { Field } from "./Field";
import styles from "./Field.module.css";

describe("Field", () => {
    it("is a field named by its label, with what sits at its end", () => {
        render(
            <Field
                label="To"
                value="ravi@example.com"
                list="people"
                onChange={() => {}}
                end={<button type="button">Cc and Bcc</button>}
            />,
        );

        const field = screen.getByRole("combobox", { name: "To" });
        expect(field).toHaveValue("ravi@example.com");
        expect(field).toHaveAttribute("list", "people");
        expect(field).not.toHaveAttribute("aria-invalid");
        expect(
            screen.getByRole("button", { name: "Cc and Bcc" }),
        ).toBeInTheDocument();
    });

    it("reports what is typed, and hands its field over", () => {
        const onChange = vi.fn();
        const ref = createRef<HTMLInputElement>();
        render(
            <Field ref={ref} label="Subject" value="" onChange={onChange} />,
        );

        fireEvent.change(screen.getByRole("textbox", { name: "Subject" }), {
            target: { value: "Saturday" },
        });

        expect(onChange).toHaveBeenCalledWith("Saturday");
        expect(ref.current).toBe(screen.getByRole("textbox"));
    });

    it("tells what it holds was refused", () => {
        const { container } = render(
            <Field
                label="To"
                value=""
                placeholder="Add an address"
                invalid
                onChange={() => {}}
            />,
        );

        expect(container.firstChild).toHaveClass(styles.invalid);
        expect(screen.getByRole("textbox")).toHaveAttribute(
            "aria-invalid",
            "true",
        );
        expect(
            screen.getByPlaceholderText("Add an address"),
        ).toBeInTheDocument();
    });
});
