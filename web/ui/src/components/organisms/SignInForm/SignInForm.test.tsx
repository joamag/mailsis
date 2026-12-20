import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { SignInForm } from "./SignInForm";
import styles from "./SignInForm.module.css";

const address = () => screen.getByLabelText("Email address");
const password = () => screen.getByLabelText("Password");

describe("SignInForm", () => {
    it("shows the logo, the title and what to use", () => {
        render(<SignInForm onSubmit={() => {}} />);

        expect(
            screen.getByRole("img", { name: "Mailsis" }),
        ).toBeInTheDocument();
        expect(
            screen.getByRole("heading", { name: "Sign in" }),
        ).toBeInTheDocument();
        expect(
            screen.getByText(
                "Use the same address and password as in your mail app.",
            ),
        ).toBeInTheDocument();
    });

    it("gives the address the cursor from the first moment", () => {
        render(<SignInForm onSubmit={() => {}} />);

        expect(address()).toHaveFocus();
    });

    it("sends the address, trimmed, and the password", () => {
        const onSubmit = vi.fn();
        render(<SignInForm onSubmit={onSubmit} />);

        fireEvent.change(address(), {
            target: { value: " nora@example.com " },
        });
        fireEvent.change(password(), { target: { value: "secret" } });
        fireEvent.click(screen.getByRole("button", { name: "Sign in" }));

        expect(onSubmit).toHaveBeenCalledWith("nora@example.com", "secret");
    });

    it("sends nothing while the server answers", () => {
        const onSubmit = vi.fn();
        render(<SignInForm onSubmit={onSubmit} busy />);

        fireEvent.submit(screen.getByRole("button", { name: "Sign in" }));

        expect(onSubmit).not.toHaveBeenCalled();
        expect(screen.getByRole("button", { name: "Sign in" })).toBeDisabled();
    });

    it("shows and hides the password, keeping the cursor in it", () => {
        const onSecret = vi.fn();
        render(<SignInForm onSubmit={() => {}} onSecret={onSecret} />);

        expect(password()).toHaveAttribute("type", "password");
        fireEvent.click(
            screen.getByRole("button", { name: "Show the password" }),
        );

        expect(password()).toHaveAttribute("type", "text");
        expect(password()).toHaveFocus();
        expect(onSecret).toHaveBeenLastCalledWith("shown");
        const hide = screen.getByRole("button", { name: "Hide the password" });
        expect(hide).toHaveAttribute("aria-pressed", "true");
        expect(hide).toHaveTextContent("Hide");

        fireEvent.click(hide);

        expect(password()).toHaveAttribute("type", "password");
        expect(onSecret).toHaveBeenLastCalledWith("hidden");
    });

    it("keeps the cursor in the password when Show is pressed with the pointer", () => {
        render(<SignInForm onSubmit={() => {}} />);
        const show = screen.getByRole("button", { name: "Show the password" });

        const pressed = fireEvent.mouseDown(show);

        expect(pressed).toBe(false);
    });

    it("tells whether the password has the cursor", () => {
        const onSecret = vi.fn();
        render(<SignInForm onSubmit={() => {}} onSecret={onSecret} />);

        fireEvent.focus(password());
        expect(onSecret).toHaveBeenLastCalledWith("hidden");

        fireEvent.blur(password());
        expect(onSecret).toHaveBeenLastCalledWith(undefined);
    });

    it("tells where the end of the address is as it is typed", () => {
        const onLook = vi.fn();
        render(<SignInForm onSubmit={() => {}} onLook={onLook} />);

        // Taking the cursor at first, the address is looked at already
        expect(onLook).toHaveBeenCalledTimes(1);
        onLook.mockClear();

        fireEvent.change(address(), { target: { value: "nora" } });

        expect(onLook).toHaveBeenLastCalledWith({
            x: 16 + Math.min(-40, 4 * 8.4),
            y: 0,
        });

        fireEvent.focus(address());

        expect(onLook).toHaveBeenCalledTimes(2);
    });

    it("keeps the space of the error, empty, when nothing went wrong", () => {
        render(<SignInForm onSubmit={() => {}} />);

        expect(screen.getByRole("alert")).toHaveTextContent("");
    });

    it.each([
        ["address", "Enter your full email address, such as nora@example.com."],
        ["password", "Enter your password."],
        ["wrong", "That address and password don't match. Try again."],
        [
            "throttled",
            "Too many tries with this address. Wait a few minutes and try again.",
        ],
        [
            "offline",
            "Mailsis can't be reached. Check your connection and try again.",
        ],
    ] as const)("tells the error %s", (error, text) => {
        render(<SignInForm onSubmit={() => {}} error={error} attempt={1} />);

        expect(screen.getByRole("alert")).toHaveTextContent(text);
    });

    it("marks the address and gives it the cursor when it is not one", () => {
        render(<SignInForm onSubmit={() => {}} error="address" attempt={1} />);

        expect(address()).toHaveAttribute("aria-invalid", "true");
        expect(address()).toHaveFocus();
        expect(password()).not.toHaveAttribute("aria-invalid");
    });

    it("clears a wrong password and keeps the address, shaking the form", () => {
        const { container, rerender } = render(
            <SignInForm onSubmit={() => {}} />,
        );
        fireEvent.change(address(), { target: { value: "nora@example.com" } });
        fireEvent.change(password(), { target: { value: "guess" } });

        rerender(<SignInForm onSubmit={() => {}} error="wrong" attempt={1} />);

        expect(password()).toHaveValue("");
        expect(password()).toHaveFocus();
        expect(password()).toHaveAttribute("aria-invalid", "true");
        expect(address()).toHaveValue("nora@example.com");
        expect(container.querySelector("form")).toHaveClass(styles.shake);
    });

    it("keeps a password that was only missing", () => {
        render(<SignInForm onSubmit={() => {}} error="password" attempt={1} />);

        expect(password()).toHaveFocus();
        expect(password()).toHaveAttribute("aria-invalid", "true");
    });
});
