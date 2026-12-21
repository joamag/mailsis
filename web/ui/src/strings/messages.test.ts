import { describe, expect, it } from "vitest";
import { messages } from "./messages";

describe("messages", () => {
    it("names the window after what is on screen, ahead of the name of the app", () => {
        expect(messages.title("Inbox")).toBe("Inbox · Mailsis");
    });

    it.each([undefined, ""])(
        "names the window after the app alone when what is on screen has no name: %s",
        (name) => {
            expect(messages.title(name)).toBe("Mailsis");
        },
    );
});

describe("messages.mail", () => {
    const at = (
        month: number,
        day: number,
        hour = 9,
        minute = 5,
        year = 2026,
    ) => new Date(year, month, day, hour, minute).getTime();
    const NOW = at(11, 20, 17, 42);

    it.each([
        [at(11, 20, 8, 5), "08:05"],
        [at(11, 21, 8, 5), "08:05"],
        [at(11, 19, 23, 59), "Yesterday"],
        [at(11, 18), "18 Dec"],
        [at(0, 3), "3 Jan"],
        [at(11, 18, 9, 5, 2025), "18 Dec 2025"],
    ])(
        "writes when an email came, as the list does: %s as '%s'",
        (time, text) => {
            expect(messages.mail.listTime(time, NOW)).toBe(text);
        },
    );

    it.each([
        [at(11, 20, 8, 5), "08:05"],
        [at(11, 19, 18, 40), "Yesterday, 18:40"],
        [at(11, 18, 20, 15), "Friday, 20:15"],
        [at(11, 14, 10, 14), "Monday, 10:14"],
        [at(11, 13, 10, 14), "13 December, 10:14"],
        [at(11, 13, 10, 14, 2025), "13 December 2025, 10:14"],
    ])(
        "writes when an email came, as a conversation does: %s as '%s'",
        (time, text) => {
            expect(messages.mail.messageTime(time, NOW)).toBe(text);
        },
    );

    it.each([
        [[], ""],
        [["you"], "you"],
        [["you", "Sofia"], "you and Sofia"],
        [["you", "Sofia", "Ravi"], "you, Sofia and Ravi"],
    ])("joins %j as they are said", (names, text) => {
        expect(messages.mail.and(names)).toBe(text);
    });

    it("says who else an email went to", () => {
        expect(messages.mail.to(["you", "Sofia Marchetti", "Ravi Menon"])).toBe(
            "to you, Sofia Marchetti and Ravi Menon",
        );
    });

    it("names a row for screen readers, saying when it is unread", () => {
        expect(messages.mail.row("Menu", "Tomás", true)).toBe(
            "Open Menu, from Tomás, unread",
        );
        expect(messages.mail.row("Menu", "Tomás", false)).toBe(
            "Open Menu, from Tomás",
        );
    });

    it("counts with the separators of thousands", () => {
        expect(messages.mail.unreadCount(12345)).toBe("12,345 unread");
        expect(messages.mail.toolbar.position(2, 12345)).toBe("2 of 12,345");
        expect(messages.mail.raw.size(1234)).toBe("Raw message, 1,234 bytes");
    });

    it.each([
        [400, "400 B"],
        [4 * 1024, "4 KB"],
        [312 * 1024 + 300, "312 KB"],
        [2.1 * 1024 * 1024, "2.1 MB"],
    ])("writes the size of a file of %i bytes as '%s'", (bytes, text) => {
        expect(messages.mail.files.size(bytes)).toBe(text);
    });

    it("tells how an email was received", () => {
        expect(messages.mail.details.receivedText(2525, true)).toBe(
            "SMTP, port 2525, encrypted with STARTTLS",
        );
        expect(messages.mail.details.receivedText(null, false)).toBe(
            "SMTP, not encrypted",
        );
    });

    it("names the sidebar and the theme by what they would become", () => {
        expect(messages.mail.sidebar(true)).toBe("Hide the sidebar");
        expect(messages.mail.sidebar(false)).toBe("Show the sidebar");
        expect(messages.mail.sidebarKey(false)).toBe("Show the sidebar, key B");
        expect(messages.mail.theme(true)).toBe("Light theme");
        expect(messages.mail.theme(false)).toBe("Dark theme");
    });

    it("says what a search didn't find", () => {
        expect(messages.mail.empty.noMatch("sea")).toBe(
            'Nothing matches "sea".',
        );
        expect(messages.mail.files.preview("fish.png")).toBe(
            "Picture fish.png",
        );
    });
});
