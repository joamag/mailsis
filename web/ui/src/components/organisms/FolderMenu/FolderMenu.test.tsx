import { act, fireEvent, render, screen } from "@testing-library/react";
import type { ComponentProps } from "react";
import { describe, expect, it, vi } from "vitest";
import { FolderMenu } from "./FolderMenu";

const menu = (props: Partial<ComponentProps<typeof FolderMenu>> = {}) => {
    const handlers = {
        onFolder: vi.fn(),
        onTheme: vi.fn(),
        onSignOut: vi.fn(),
    };
    render(
        <FolderMenu
            folder="archive"
            chosen
            counts={{ folders: { inbox: 4 }, kinds: {} }}
            dark={false}
            {...handlers}
            {...props}
        />,
    );
    return handlers;
};

const button = () =>
    screen.getByRole("button", { name: "Folders, now in Archive" });

/**
 * Presses Esc on the page, telling whether something took it.
 */
const escape = () => {
    let taken = false;
    act(() => {
        taken = !document.dispatchEvent(
            new KeyboardEvent("keydown", { key: "Escape", cancelable: true }),
        );
    });
    return taken;
};

describe("FolderMenu", () => {
    it("is the balloon with the name of the folder, its menu closed", () => {
        menu();

        expect(button()).toHaveTextContent("Archive");
        expect(button()).toHaveAttribute("aria-expanded", "false");
        expect(button().querySelector("svg")).toBeInTheDocument();
        expect(screen.queryByRole("button", { name: /^Inbox/ })).toBeNull();
    });

    it("opens the folders, the theme and Sign out, the folder shown chosen", () => {
        menu();

        fireEvent.click(button());

        expect(button()).toHaveAttribute("aria-expanded", "true");
        expect(
            screen.getByRole("button", { name: /^Inbox/ }),
        ).toHaveTextContent("Inbox4");
        expect(screen.getByRole("button", { name: "Archive" })).toHaveAttribute(
            "aria-current",
            "true",
        );
        expect(
            screen.getByRole("button", { name: "Dark theme" }),
        ).toBeInTheDocument();
        expect(
            screen.getByRole("button", { name: "Sign out" }),
        ).toBeInTheDocument();
    });

    it("chooses no folder while a type or a search shows", () => {
        menu({ folder: "inbox", chosen: false });

        fireEvent.click(
            screen.getByRole("button", { name: "Folders, now in Inbox" }),
        );

        expect(
            screen.getByRole("button", { name: /^Inbox/ }),
        ).not.toHaveAttribute("aria-current");
    });

    it.each([
        ["a folder", "Sent", "onFolder"],
        ["the theme", "Dark theme", "onTheme"],
        ["Sign out", "Sign out", "onSignOut"],
    ] as const)("does what %s stands for, and closes", (_, name, handler) => {
        const handlers = menu();
        fireEvent.click(button());

        fireEvent.click(screen.getByRole("button", { name }));

        expect(handlers[handler]).toHaveBeenCalledOnce();
        if (handler === "onFolder") {
            expect(handlers.onFolder).toHaveBeenCalledWith("sent");
        }
        expect(button()).toHaveAttribute("aria-expanded", "false");
    });

    it("closes on a press outside, and not on one inside", () => {
        menu();
        fireEvent.click(button());

        fireEvent.pointerDown(screen.getByRole("button", { name: "Sent" }));
        expect(button()).toHaveAttribute("aria-expanded", "true");

        fireEvent.pointerDown(document.body);
        expect(button()).toHaveAttribute("aria-expanded", "false");
    });

    it("closes on Esc before anything else hears it, and leaves it alone once closed", () => {
        menu();
        fireEvent.click(button());

        expect(escape()).toBe(true);
        expect(button()).toHaveAttribute("aria-expanded", "false");

        expect(escape()).toBe(false);
    });

    it("leaves the other keys alone while open", () => {
        menu();
        fireEvent.click(button());

        expect(
            !document.dispatchEvent(
                new KeyboardEvent("keydown", { key: "j", cancelable: true }),
            ),
        ).toBe(false);
        expect(button()).toHaveAttribute("aria-expanded", "true");
    });
});
