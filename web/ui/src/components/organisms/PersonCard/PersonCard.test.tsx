import { act, fireEvent, render, screen } from "@testing-library/react";
import type { ComponentProps } from "react";
import { describe, expect, it, vi } from "vitest";
import type { PersonStats } from "../../../api/types";
import { NOW, entry } from "../../../test/mail";
import { CARD_WIDTH, PersonCard, lineOf, placeOf } from "./PersonCard";

const TOMAS = { name: "Tomás Reis", address: "tomas@northpier.example" };

/**
 * What the mailbox holds of Tomás, who wrote 3 emails to Nora and got 1.
 */
const stats = (fields: Partial<PersonStats> = {}): PersonStats => ({
    address: TOMAS.address,
    from_them: 3,
    from_you: 1,
    files: 2,
    automatic: false,
    sent: null,
    conversations: [
        entry({ thread: "photos", subject: "Photos", date: NOW - 60 * 1000 }),
        entry({ thread: "blank", subject: "" }),
    ],
    ...fields,
});

const ROOM = { width: 1400, height: 800 };

const card = (props: Partial<ComponentProps<typeof PersonCard>> = {}) => {
    const handlers = {
        onOpen: vi.fn(),
        onWrite: vi.fn(),
        onAll: vi.fn(),
        onPointerEnter: vi.fn(),
        onPointerLeave: vi.fn(),
    };
    render(
        <PersonCard
            person={TOMAS}
            stats={stats()}
            own={false}
            unread={4}
            now={NOW}
            anchor={{ top: 100, bottom: 120, left: 200, right: 300 }}
            {...handlers}
            {...props}
        />,
    );
    return handlers;
};

const dialog = () => screen.getByRole("dialog", { name: "About Tomás Reis" });

describe("lineOf", () => {
    it.each([
        ["the user", undefined, true, "This is you"],
        ["nobody known yet", undefined, false, ""],
        ["a machine", stats({ automatic: true }), false, "Automatic sender"],
        [
            "someone only written to",
            stats({ from_them: 0 }),
            false,
            "You wrote to them",
        ],
        [
            "someone written to and back",
            stats(),
            false,
            "You write to each other",
        ],
        [
            "someone writing for the first time",
            stats({ from_them: 1, from_you: 0 }),
            false,
            "First time writing to you",
        ],
        ["someone who writes", stats({ from_you: 0 }), false, "Writes to you"],
    ])("says how %s writes", (_, given, own, line) => {
        expect(lineOf(given, own)).toBe(line);
    });
});

describe("placeOf", () => {
    const anchor = { top: 100, bottom: 120, left: 200, right: 300 };

    it("places the card below what it is about", () => {
        expect(placeOf(anchor, 300, ROOM)).toEqual({ top: 128, left: 200 });
    });

    it("places the card above when there is no room below", () => {
        expect(
            placeOf({ ...anchor, top: 600, bottom: 620 }, 300, ROOM),
        ).toEqual({
            top: 292,
            left: 200,
        });
    });

    it("places the card beside in a short window, or before it at the right edge", () => {
        expect(placeOf(anchor, 400, { width: 1400, height: 420 })).toEqual({
            top: 12,
            left: 308,
        });
        expect(
            placeOf({ ...anchor, left: 1200, right: 1300 }, 400, {
                width: 1400,
                height: 420,
            }),
        ).toEqual({ top: 12, left: 1200 - 8 - CARD_WIDTH });
    });

    it("keeps the card in the window", () => {
        expect(
            placeOf({ ...anchor, left: 1300, right: 1390 }, 300, ROOM).left,
        ).toBe(1400 - CARD_WIDTH - 8);
        expect(placeOf({ ...anchor, left: -50 }, 300, ROOM).left).toBe(8);
    });
});

describe("PersonCard", () => {
    it("tells who they are, how they write, and what the mailbox holds of them", () => {
        card({ verified: true });

        expect(dialog()).toHaveTextContent("Tomás Reis");
        expect(dialog()).toHaveTextContent("You write to each other");
        expect(dialog()).toHaveTextContent("tomas@northpier.example");
        expect(dialog()).toHaveTextContent(
            "SenderVerified by SPF, DKIM and DMARC",
        );
        expect(dialog()).toHaveTextContent("Messages3 from them, 1 from you");
        expect(dialog()).toHaveTextContent("Files2 received");
        expect(dialog()).toHaveTextContent("Other emails");
        expect(dialog().style.top).toBe("128px");
    });

    it("tells of failed checks, and nothing of checks unknown or of someone who never wrote", () => {
        card({ verified: false });
        expect(dialog()).toHaveTextContent("Failed the DKIM and DMARC checks");
    });

    it("tells nothing of the sender with checks unknown", () => {
        card();

        expect(dialog()).not.toHaveTextContent("Sender");
    });

    it("tells nothing of the sender nor files of someone who never wrote", () => {
        card({ verified: true, stats: stats({ from_them: 0, files: 0 }) });

        expect(dialog()).not.toHaveTextContent("Sender");
        expect(dialog()).not.toHaveTextContent("Files");
        expect(dialog()).toHaveTextContent("Messages1 from you");
    });

    it("shows who they are before what the mailbox holds of them has come", () => {
        card({ stats: undefined });

        expect(dialog()).toHaveTextContent("tomas@northpier.example");
        expect(dialog()).not.toHaveTextContent("Messages");
        expect(
            screen.getByRole("button", { name: "Write" }),
        ).toBeInTheDocument();
    });

    it("opens their other emails, writes to them and shows all their emails", () => {
        const { onOpen, onWrite, onAll } = card();

        fireEvent.click(screen.getByRole("button", { name: /^Photos/ }));
        fireEvent.click(
            screen.getByRole("button", { name: /^\(no subject\)/ }),
        );
        fireEvent.click(screen.getByRole("button", { name: "Write" }));
        fireEvent.click(screen.getByRole("button", { name: "See all emails" }));

        expect(onOpen.mock.calls).toEqual([["photos"], ["blank"]]);
        expect(onWrite).toHaveBeenCalledOnce();
        expect(onAll).toHaveBeenCalledOnce();
    });

    it("offers no Write to a machine", () => {
        card({ stats: stats({ automatic: true, conversations: [] }) });

        expect(screen.queryByRole("button", { name: "Write" })).toBeNull();
        expect(dialog()).not.toHaveTextContent("Other emails");
    });

    it("tells the user their unread and sent emails on their own card", () => {
        card({
            person: { name: "Nora Vale", address: "nora@example.com" },
            own: true,
            stats: stats({ sent: 1 }),
        });

        const own = screen.getByRole("dialog", { name: "About Nora Vale" });
        expect(own).toHaveTextContent("This is you");
        expect(own).toHaveTextContent("Inbox4 unread emails");
        expect(own).toHaveTextContent("Sent1 email in the Sent folder");
        expect(screen.queryByRole("button", { name: "Write" })).toBeNull();
        expect(
            screen.queryByRole("button", { name: "See all emails" }),
        ).toBeNull();
    });

    it("names someone without a name by their address", () => {
        card({ person: { name: "", address: "a@b.c" }, stats: undefined });

        expect(
            screen.getByRole("dialog", { name: "About a@b.c" }),
        ).toBeInTheDocument();
    });

    it("copies the address, and says so", async () => {
        const writeText = vi.fn(() => Promise.resolve());
        vi.stubGlobal("navigator", { clipboard: { writeText } });
        card();

        await act(async () =>
            fireEvent.click(screen.getByRole("button", { name: "Copy" })),
        );

        expect(writeText).toHaveBeenCalledWith("tomas@northpier.example");
        expect(
            screen.getByRole("button", { name: "Copied" }),
        ).toBeInTheDocument();
    });

    it("says nothing when the address can't be copied", async () => {
        vi.stubGlobal("navigator", {
            clipboard: { writeText: () => Promise.reject(new Error("denied")) },
        });
        card();

        await act(async () =>
            fireEvent.click(screen.getByRole("button", { name: "Copy" })),
        );

        expect(
            screen.getByRole("button", { name: "Copy" }),
        ).toBeInTheDocument();
    });

    it("tells when the pointer comes onto it and leaves it", () => {
        const { onPointerEnter, onPointerLeave } = card();

        fireEvent.pointerEnter(dialog());
        fireEvent.pointerLeave(dialog());

        expect(onPointerEnter).toHaveBeenCalledOnce();
        expect(onPointerLeave).toHaveBeenCalledOnce();
    });
});
