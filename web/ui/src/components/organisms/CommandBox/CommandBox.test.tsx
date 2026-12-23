import { fireEvent, render, screen } from "@testing-library/react";
import type { ComponentProps } from "react";
import { describe, expect, it, vi } from "vitest";
import { commandsOf, matching } from "../../../state/commands";
import { conversation } from "../../../test/mail";
import { CommandBox } from "./CommandBox";

const ARCHIVE = matching(commandsOf(), "archive");

const EMAILS = [
    conversation("menu", {}, { subject: "Menu for Saturday" }),
    conversation("blank", {}, { subject: "" }),
];

const box = (props: Partial<ComponentProps<typeof CommandBox>> = {}) => {
    const handlers = {
        onQuery: vi.fn(),
        onCommand: vi.fn(),
        onEmail: vi.fn(),
        onSearch: vi.fn(),
        onClose: vi.fn(),
    };
    const view = render(
        <CommandBox
            query="archive"
            commands={ARCHIVE}
            emails={[]}
            {...handlers}
            {...props}
        />,
    );
    return { ...handlers, ...view };
};

const field = () =>
    screen.getByRole("combobox", { name: "Search and commands" });

const chosen = () =>
    screen.getByRole("option", { selected: true }).textContent ?? "";

const press = (key: string) => fireEvent.keyDown(field(), { key });

describe("CommandBox", () => {
    it("is a dialog with its field ready to type in, and the commands found", () => {
        box();

        expect(
            screen.getByRole("dialog", { name: "Search and commands" }),
        ).toBeInTheDocument();
        expect(field()).toHaveFocus();
        expect(field()).toHaveValue("archive");
        expect(
            screen.getAllByRole("option").map((option) => option.textContent),
        ).toEqual(["ArchiveE", "Go to Archive"]);
        expect(chosen()).toBe("ArchiveE");
        expect(field()).toHaveAttribute(
            "aria-activedescendant",
            screen.getByRole("option", { selected: true }).id,
        );
    });

    it("reports what is typed, choosing the first option again", () => {
        const { onQuery } = box();
        press("ArrowDown");

        fireEvent.change(field(), { target: { value: "arch" } });

        expect(onQuery).toHaveBeenCalledWith("arch");
        expect(chosen()).toBe("ArchiveE");
    });

    it("chooses with the arrows, never past the ends, and does it with Enter", () => {
        const { onCommand } = box();

        press("ArrowUp");
        expect(chosen()).toBe("ArchiveE");
        press("ArrowDown");
        press("ArrowDown");
        expect(chosen()).toBe("Go to Archive");

        press("Enter");

        expect(onCommand).toHaveBeenCalledWith("folder:archive");
    });

    it("lists the emails found, and every email with what is typed last", () => {
        const { onEmail, onSearch } = box({
            query: " saturday ",
            commands: [],
            emails: EMAILS,
        });

        expect(
            screen.getAllByRole("option").map((option) => option.textContent),
        ).toEqual([
            "TRMenu for Saturday",
            "TR(no subject)",
            'Show every email with "saturday"',
        ]);

        fireEvent.click(
            screen.getByRole("option", { name: /Menu for Saturday/ }),
        );
        fireEvent.pointerMove(
            screen.getByRole("option", { name: /Show every/ }),
        );
        expect(chosen()).toBe('Show every email with "saturday"');
        press("Enter");

        expect(onEmail).toHaveBeenCalledWith("menu");
        expect(onSearch).toHaveBeenCalledWith("saturday");
    });

    it("says when nothing is found, and does nothing on Enter", () => {
        const { onCommand } = box({ query: "zzz", commands: [] });

        expect(
            screen.getByText('Nothing found. Try "archive" or a name.'),
        ).toBeInTheDocument();
        expect(field()).not.toHaveAttribute("aria-activedescendant");

        press("Enter");

        expect(onCommand).not.toHaveBeenCalled();
    });

    it("closes on Esc, which nothing else hears, and with a click on the dimmed app", () => {
        const outside = vi.fn();
        document.addEventListener("keydown", outside);
        const { onClose, container } = box();

        press("Escape");
        fireEvent.click(container.firstChild as HTMLElement);

        expect(onClose).toHaveBeenCalledTimes(2);
        expect(outside).not.toHaveBeenCalled();
        document.removeEventListener("keydown", outside);
    });

    it("leaves other keys to the field", () => {
        const { onCommand, onClose } = box();

        press("a");

        expect(onCommand).not.toHaveBeenCalled();
        expect(onClose).not.toHaveBeenCalled();
    });
});
