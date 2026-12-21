import { fireEvent, render, screen } from "@testing-library/react";
import type { ComponentProps } from "react";
import { describe, expect, it, vi } from "vitest";
import { MessageToolbar } from "./MessageToolbar";

const toolbar = (
    props: Partial<ComponentProps<typeof MessageToolbar>> = {},
) => {
    const handlers = {
        onBack: vi.fn(),
        onArchive: vi.fn(),
        onLater: vi.fn(),
        onRead: vi.fn(),
        onStar: vi.fn(),
        onTrash: vi.fn(),
        onPrevious: vi.fn(),
        onNext: vi.fn(),
        onReply: vi.fn(),
    };
    render(
        <MessageToolbar
            back
            unread={false}
            starred={false}
            position={{ index: 2, total: 1234 }}
            {...handlers}
            {...props}
        />,
    );
    return handlers;
};

describe("MessageToolbar", () => {
    it("is a toolbar of the actions on the open email", () => {
        toolbar();

        expect(
            screen.getByRole("toolbar", { name: "Email actions" }),
        ).toBeInTheDocument();
    });

    it.each([
        ["Back to the list", "onBack"],
        ["Archive", "onArchive"],
        ["Read later", "onLater"],
        ["Mark as unread", "onRead"],
        ["Star", "onStar"],
        ["Delete", "onTrash"],
        ["Previous email", "onPrevious"],
        ["Next email", "onNext"],
        ["Reply", "onReply"],
    ] as const)("does what %s says", (name, handler) => {
        const handlers = toolbar();

        fireEvent.click(screen.getByRole("button", { name }));

        expect(handlers[handler]).toHaveBeenCalledTimes(1);
    });

    it("tells where the email is in the list", () => {
        toolbar();

        expect(screen.getByText("2 of 1,234")).toBeInTheDocument();
    });

    it("has no way back in Split, nor a position for an email out of the list", () => {
        toolbar({ back: false, position: undefined });

        expect(
            screen.queryByRole("button", { name: "Back to the list" }),
        ).not.toBeInTheDocument();
        expect(
            screen.queryByRole("button", { name: "Next email" }),
        ).not.toBeInTheDocument();
    });

    it("marks as read what is unread, and stars pressed", () => {
        toolbar({ unread: true, starred: true });

        expect(
            screen.getByRole("button", { name: "Mark as read" }),
        ).toBeInTheDocument();
        expect(screen.getByRole("button", { name: "Star" })).toHaveAttribute(
            "aria-pressed",
            "true",
        );
    });
});
