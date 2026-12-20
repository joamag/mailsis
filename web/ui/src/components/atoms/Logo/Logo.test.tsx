import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Logo } from "./Logo";

describe("Logo", () => {
    it("is a picture named after the app", () => {
        render(<Logo />);

        expect(
            screen.getByRole("img", { name: "Mailsis" }),
        ).toBeInTheDocument();
    });

    it("is drawn at the size it is given", () => {
        render(<Logo size={36} />);

        expect(screen.getByRole("img")).toHaveStyle({ fontSize: "36px" });
    });

    it("is the balloon and the name, side by side", () => {
        const { container } = render(<Logo />);

        expect(container.querySelectorAll("svg")).toHaveLength(2);
    });
});
