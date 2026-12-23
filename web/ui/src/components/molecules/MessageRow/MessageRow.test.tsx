import { fireEvent, render, screen } from "@testing-library/react";
import type { ComponentProps } from "react";
import { describe, expect, it, vi } from "vitest";
import { MessageRow } from "./MessageRow";
import styles from "./MessageRow.module.css";

const LABELS = {
    star: "Star",
    archive: "Archive",
    later: "Read later",
    read: "Mark as read",
};

const row = (props: Partial<ComponentProps<typeof MessageRow>> = {}) => {
    const handlers = {
        onOpen: vi.fn(),
        onStar: vi.fn(),
        onArchive: vi.fn(),
        onLater: vi.fn(),
        onRead: vi.fn(),
    };
    const result = render(
        <MessageRow
            layout="list"
            who="Tomás Reis"
            subject="Menu for Saturday"
            preview="Perfect. Then this is the plan."
            time="17:42"
            unread={false}
            starred={false}
            files={false}
            chosen={false}
            label="Open Menu for Saturday, from Tomás Reis"
            labels={LABELS}
            {...handlers}
            {...props}
        />,
    );
    return {
        ...handlers,
        ...result,
        row: result.container.firstChild as HTMLElement,
    };
};

describe("MessageRow", () => {
    it("shows the sender, the subject, the preview and the time", () => {
        const { row: element } = row();

        expect(element).toHaveTextContent("Tomás Reis");
        expect(element).toHaveTextContent("Menu for Saturday");
        expect(element).toHaveTextContent("Perfect. Then this is the plan.");
        expect(element).toHaveTextContent("17:42");
    });

    it("opens with the button that covers it, named for screen readers", () => {
        const { onOpen } = row();

        fireEvent.click(
            screen.getByRole("button", {
                name: "Open Menu for Saturday, from Tomás Reis",
            }),
        );

        expect(onOpen).toHaveBeenCalledTimes(1);
    });

    it("is bold and dotted when unread", () => {
        const { row: element } = row({ unread: true });

        expect(element).toHaveClass(styles.unread);
    });

    it("is marked as current when it is the chosen row", () => {
        const { row: element } = row({ chosen: true });

        expect(element).toHaveClass(styles.chosen);
        expect(screen.getByRole("button", { name: /Open/ })).toHaveAttribute(
            "aria-current",
            "true",
        );
    });

    it("shows a clip when there are files", () => {
        const { container } = row({ files: true });

        expect(
            container.querySelector(`.${styles.clip} svg`),
        ).toBeInTheDocument();
    });

    it("has its actions in List, which do what they say", () => {
        const { onArchive, onLater, onRead } = row();

        fireEvent.click(screen.getByRole("button", { name: "Archive" }));
        fireEvent.click(screen.getByRole("button", { name: "Read later" }));
        fireEvent.click(screen.getByRole("button", { name: "Mark as read" }));

        expect(onArchive).toHaveBeenCalledTimes(1);
        expect(onLater).toHaveBeenCalledTimes(1);
        expect(onRead).toHaveBeenCalledTimes(1);
    });

    it.each(["split", "focus"] as const)("has no actions in %s", (layout) => {
        const { row: element } = row({ layout });

        expect(element).toHaveClass(styles[layout]);
        expect(
            screen.queryByRole("button", { name: "Archive" }),
        ).not.toBeInTheDocument();
    });

    it("gains a star that can be pressed, with the sidebar in List", () => {
        const { onStar, row: element } = row({ star: true, starred: true });

        const star = screen.getByRole("button", { name: "Star" });
        expect(star).toHaveAttribute("aria-pressed", "true");
        expect(element).toHaveClass(styles.starred);
        fireEvent.click(star);
        expect(onStar).toHaveBeenCalledTimes(1);
    });

    it("slides in when it just came", () => {
        const { row: element } = row({ fresh: true });

        expect(element).toHaveClass(styles.fresh);
    });

    it("shows what stands before the subject", () => {
        row({ badge: <i>Sending</i> });

        expect(screen.getByText("Sending")).toBeInTheDocument();
    });
});
