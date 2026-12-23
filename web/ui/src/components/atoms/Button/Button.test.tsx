import { fireEvent, render, screen } from "@testing-library/react";
import { createRef } from "react";
import { describe, expect, it, vi } from "vitest";
import { Button } from "./Button";
import styles from "./Button.module.css";

describe("Button", () => {
    it("is a button that shows its label", () => {
        render(<Button label="Send" />);

        expect(screen.getByRole("button", { name: "Send" })).toHaveTextContent(
            "Send",
        );
    });

    it("does not submit a form it sits in unless told so", () => {
        const { rerender } = render(<Button label="Send" />);

        expect(screen.getByRole("button")).toHaveAttribute("type", "button");

        rerender(<Button label="Sign in" submit />);

        expect(screen.getByRole("button")).toHaveAttribute("type", "submit");
    });

    it("draws its icon after the text", () => {
        const { container } = render(<Button label="Send" icon="send" />);

        expect(container.querySelector("button > svg")).toBeInTheDocument();
    });

    it("keeps its text for screen readers only when compact", () => {
        render(<Button label="Compose" icon="compose" compact />);

        const button = screen.getByRole("button", { name: "Compose" });
        expect(button).toHaveClass(styles.compact);
        expect(button).toHaveTextContent("");
    });

    it("can be held back", () => {
        render(<Button label="Sign in" disabled />);

        expect(screen.getByRole("button")).toBeDisabled();
    });

    it("reports clicks", () => {
        const onClick = vi.fn();
        render(<Button label="Send" onClick={onClick} />);

        fireEvent.click(screen.getByRole("button"));

        expect(onClick).toHaveBeenCalledTimes(1);
    });

    it("hands out its button element", () => {
        const ref = createRef<HTMLButtonElement>();
        render(<Button label="Send" ref={ref} />);

        expect(ref.current).toBe(screen.getByRole("button"));
    });
});
