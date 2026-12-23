import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { FolderEntry } from "./FolderEntry";
import styles from "./FolderEntry.module.css";

describe("FolderEntry", () => {
    it("is a button with the name of the folder and its unread count", () => {
        const onClick = vi.fn();
        render(
            <FolderEntry
                label="Inbox"
                icon="inbox"
                count={1234}
                countLabel={(count) => `${count} unread`}
                onClick={onClick}
            />,
        );

        const entry = screen.getByRole("button", {
            name: "Inbox, 1234 unread",
        });
        expect(entry).toHaveTextContent("1,234");
        fireEvent.click(entry);
        expect(onClick).toHaveBeenCalledTimes(1);
        expect(entry.querySelector("svg")).toBeInTheDocument();
    });

    it("leaves out a count of nothing", () => {
        render(
            <FolderEntry
                label="Trash"
                icon="trash"
                count={0}
                onClick={() => {}}
            />,
        );

        expect(screen.getByRole("button")).toHaveTextContent(/^Trash$/);
    });

    it("draws the square of a type", () => {
        render(<FolderEntry label="Alerts" kind="alerts" onClick={() => {}} />);

        expect(
            screen.getByRole("button").querySelector("i"),
        ).toBeInTheDocument();
    });

    it("is marked as where the user is", () => {
        render(
            <FolderEntry
                label="Inbox"
                icon="inbox"
                chosen
                onClick={() => {}}
            />,
        );

        const entry = screen.getByRole("button");
        expect(entry).toHaveAttribute("aria-current", "true");
        expect(entry).toHaveClass(styles.chosen);
    });
});
