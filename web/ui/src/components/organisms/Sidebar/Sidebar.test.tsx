import { fireEvent, render, screen } from "@testing-library/react";
import type { ComponentProps } from "react";
import { describe, expect, it, vi } from "vitest";
import { Sidebar } from "./Sidebar";

const sidebar = (props: Partial<ComponentProps<typeof Sidebar>> = {}) => {
    const handlers = {
        onCompose: vi.fn(),
        onFolder: vi.fn(),
        onKind: vi.fn(),
        onTheme: vi.fn(),
        onSignOut: vi.fn(),
    };
    render(
        <Sidebar
            folder="inbox"
            searching={false}
            counts={{
                folders: { inbox: 12, later: 3 },
                kinds: { people: 6, alerts: 2 },
            }}
            dark={false}
            {...handlers}
            {...props}
        />,
    );
    return handlers;
};

describe("Sidebar", () => {
    it("is the navigation of the folders, with Compose first", () => {
        const { onCompose } = sidebar();

        expect(
            screen.getByRole("navigation", { name: "Folders" }),
        ).toBeInTheDocument();
        fireEvent.click(screen.getByRole("button", { name: "Compose" }));
        expect(onCompose).toHaveBeenCalledTimes(1);
    });

    it("counts the unread conversations of the inbox, and of each type", () => {
        sidebar();

        expect(
            screen.getByRole("button", { name: "Inbox, 12 unread" }),
        ).toBeInTheDocument();
        expect(
            screen.getByRole("button", { name: "Later" }),
        ).toBeInTheDocument();
        expect(
            screen.getByRole("button", { name: "People, 6 unread" }),
        ).toBeInTheDocument();
        expect(
            screen.getByRole("button", { name: "Receipts" }),
        ).toBeInTheDocument();
    });

    it("marks the inbox as where the user is", () => {
        sidebar();

        expect(
            screen.getByRole("button", { name: "Inbox, 12 unread" }),
        ).toHaveAttribute("aria-current", "true");
    });

    it("marks a type, and not the inbox, when one is chosen", () => {
        sidebar({ kind: "alerts" });

        expect(
            screen.getByRole("button", { name: "Inbox, 12 unread" }),
        ).not.toHaveAttribute("aria-current");
        expect(
            screen.getByRole("button", { name: "Alerts, 2 unread" }),
        ).toHaveAttribute("aria-current", "true");
    });

    it("marks no folder while searching", () => {
        sidebar({ searching: true });

        expect(screen.queryAllByRole("button", { current: true })).toHaveLength(
            0,
        );
    });

    it("goes to a folder and to a type", () => {
        const { onFolder, onKind } = sidebar();

        fireEvent.click(screen.getByRole("button", { name: "Archive" }));
        fireEvent.click(screen.getByRole("button", { name: "Reading" }));

        expect(onFolder).toHaveBeenCalledWith("archive");
        expect(onKind).toHaveBeenCalledWith("reading");
    });

    it("switches the theme, naming the other one", () => {
        const { onTheme } = sidebar();

        fireEvent.click(screen.getByRole("button", { name: "Dark theme" }));

        expect(onTheme).toHaveBeenCalledTimes(1);
    });

    it("offers the light theme in the dark one", () => {
        sidebar({ dark: true });

        expect(
            screen.getByRole("button", { name: "Light theme" }),
        ).toBeInTheDocument();
    });

    it("signs out", () => {
        const { onSignOut } = sidebar();

        fireEvent.click(screen.getByRole("button", { name: "Sign out" }));

        expect(onSignOut).toHaveBeenCalledTimes(1);
    });
});
