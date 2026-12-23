import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Avatar, colourOf, initialsOf } from "./Avatar";
import styles from "./Avatar.module.css";

describe("colourOf", () => {
    it("gives an address the same colour every time, whatever its case", () => {
        expect(colourOf("tomas@northpier.example")).toBe(
            colourOf("Tomas@NorthPier.example"),
        );
        expect(colourOf("tomas@northpier.example")).toMatch(/^#[0-9A-F]{6}$/);
    });
});

describe("initialsOf", () => {
    it.each([
        ["Tomás Reis", "tomas@x", "TR"],
        ["Sofia de la Marchetti", "s@x", "SD"],
        ["", "nora.vale@example.com", "NV"],
        ["", "builds@ci.example", "B"],
        ["Øyvind", "o@x", "Ø"],
        ["", "", "?"],
    ])("writes the initials of '%s' <%s> as %s", (name, address, initials) => {
        expect(initialsOf(name, address)).toBe(initials);
    });
});

describe("Avatar", () => {
    it("shows the initials, hidden from screen readers as the name says them", () => {
        const { container } = render(
            <Avatar name="Tomás Reis" address="tomas@northpier.example" />,
        );

        const avatar = container.firstChild as HTMLElement;
        expect(avatar).toHaveTextContent("TR");
        expect(avatar).toHaveAttribute("aria-hidden", "true");
        expect(avatar).toHaveClass(styles.regular);
    });

    it("draws the user's own avatar in a colour of its own", () => {
        const { container } = render(
            <Avatar name="Nora" address="nora@example.com" own size="large" />,
        );

        const avatar = container.firstChild as HTMLElement;
        expect(avatar.style.background).toBe("rgb(122, 68, 48)");
        expect(avatar).toHaveClass(styles.large);
    });
});
