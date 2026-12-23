import { fireEvent, render, screen } from "@testing-library/react";
import { createRef } from "react";
import { describe, expect, it, vi } from "vitest";
import { IconButton } from "./IconButton";
import styles from "./IconButton.module.css";

describe("IconButton", () => {
    it("is named for screen readers and as its tooltip", () => {
        render(<IconButton icon="archive" label="Archive" />);

        const button = screen.getByRole("button", { name: "Archive" });
        expect(button).toHaveAttribute("title", "Archive");
        expect(button).toHaveAttribute("type", "button");
    });

    it("tells whether it is pressed when it is a toggle", () => {
        const { rerender } = render(<IconButton icon="star" label="Star" />);

        expect(screen.getByRole("button")).not.toHaveAttribute("aria-pressed");

        rerender(<IconButton icon="star" label="Star" pressed />);

        const button = screen.getByRole("button");
        expect(button).toHaveAttribute("aria-pressed", "true");
        expect(button).toHaveClass(styles.pressed);
    });

    it("reports clicks", () => {
        const onClick = vi.fn();
        render(<IconButton icon="close" label="Close" onClick={onClick} />);

        fireEvent.click(screen.getByRole("button"));

        expect(onClick).toHaveBeenCalledTimes(1);
    });

    it("hands out its button element", () => {
        const ref = createRef<HTMLButtonElement>();
        render(<IconButton icon="close" label="Close" ref={ref} />);

        expect(ref.current).toBe(screen.getByRole("button"));
    });
});
