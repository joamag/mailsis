import { fireEvent, render, screen } from "@testing-library/react";
import { createRef } from "react";
import { describe, expect, it, vi } from "vitest";
import { TextButton } from "./TextButton";

describe("TextButton", () => {
    it("is a button named by its text", () => {
        render(<TextButton label="View raw message" />);

        expect(
            screen.getByRole("button", { name: "View raw message" }),
        ).toHaveAttribute("type", "button");
    });

    it("draws its icon before the text", () => {
        const { container } = render(
            <TextButton label="Reply all" icon="replyAll" />,
        );

        expect(container.querySelector("button")?.firstChild?.nodeName).toBe(
            "svg",
        );
    });

    it("is named by its description when it has one", () => {
        render(<TextButton label="Show" description="Show the password" />);

        expect(
            screen.getByRole("button", { name: "Show the password" }),
        ).toHaveTextContent("Show");
    });

    it("tells whether it is pressed when it is a toggle", () => {
        const { rerender } = render(<TextButton label="Show" />);

        expect(screen.getByRole("button")).not.toHaveAttribute("aria-pressed");

        rerender(<TextButton label="Hide" pressed />);

        expect(screen.getByRole("button")).toHaveAttribute(
            "aria-pressed",
            "true",
        );
    });

    it("reports clicks", () => {
        const onClick = vi.fn();
        render(<TextButton label="Copy" onClick={onClick} />);

        fireEvent.click(screen.getByRole("button"));

        expect(onClick).toHaveBeenCalledTimes(1);
    });

    it("hands out its button element", () => {
        const ref = createRef<HTMLButtonElement>();
        render(<TextButton label="Copy" ref={ref} />);

        expect(ref.current).toBe(screen.getByRole("button"));
    });
});
