import { fireEvent, render, screen } from "@testing-library/react";
import { createRef } from "react";
import { describe, expect, it, vi } from "vitest";
import { TextInput } from "./TextInput";
import styles from "./TextInput.module.css";

describe("TextInput", () => {
    it("is a field named by its label", () => {
        render(
            <TextInput label="Email address" value="" onChange={() => {}} />,
        );

        expect(
            screen.getByRole("textbox", { name: "Email address" }),
        ).toHaveAttribute("type", "text");
    });

    it("shows its value and reports what is typed", () => {
        const onChange = vi.fn();
        render(
            <TextInput
                label="Email address"
                value="nora"
                onChange={onChange}
            />,
        );

        const input = screen.getByRole("textbox");
        expect(input).toHaveValue("nora");
        fireEvent.change(input, { target: { value: "nora@" } });
        expect(onChange).toHaveBeenCalledWith("nora@");
    });

    it("takes the type, the hint and the autocomplete it is given", () => {
        render(
            <TextInput
                label="Email address"
                value=""
                onChange={() => {}}
                type="email"
                placeholder="nora@example.com"
                autoComplete="username"
            />,
        );

        const input = screen.getByRole("textbox");
        expect(input).toHaveAttribute("type", "email");
        expect(input).toHaveAttribute("placeholder", "nora@example.com");
        expect(input).toHaveAttribute("autocomplete", "username");
    });

    it("is marked as wrong only when told so", () => {
        const { rerender } = render(
            <TextInput label="Password" value="" onChange={() => {}} />,
        );

        expect(screen.getByLabelText("Password")).not.toHaveAttribute(
            "aria-invalid",
        );

        rerender(
            <TextInput label="Password" value="" onChange={() => {}} invalid />,
        );

        expect(screen.getByLabelText("Password")).toHaveAttribute(
            "aria-invalid",
            "true",
        );
    });

    it("keeps room for what sits at its end", () => {
        render(
            <TextInput
                label="Password"
                value=""
                onChange={() => {}}
                end={<button type="button">Show</button>}
            />,
        );

        expect(screen.getByLabelText("Password")).toHaveClass(styles.room);
        expect(
            screen.getByRole("button", { name: "Show" }),
        ).toBeInTheDocument();
    });

    it("reports when it takes and loses the cursor", () => {
        const onFocus = vi.fn();
        const onBlur = vi.fn();
        render(
            <TextInput
                label="Password"
                value=""
                onChange={() => {}}
                onFocus={onFocus}
                onBlur={onBlur}
            />,
        );

        fireEvent.focus(screen.getByLabelText("Password"));
        fireEvent.blur(screen.getByLabelText("Password"));

        expect(onFocus).toHaveBeenCalledTimes(1);
        expect(onBlur).toHaveBeenCalledTimes(1);
    });

    it("hands out its input element", () => {
        const ref = createRef<HTMLInputElement>();
        render(
            <TextInput
                label="Password"
                value=""
                onChange={() => {}}
                ref={ref}
            />,
        );

        expect(ref.current).toBe(screen.getByLabelText("Password"));
    });
});
