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

    it("counts the older emails of a conversation", () => {
        expect(messages.mail.earlier(1)).toBe("1 earlier email");
        expect(messages.mail.earlier(12)).toBe("12 earlier emails");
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
        const { receivedText } = messages.mail.details;
        expect(receivedText("SMTP", 2525, true)).toBe(
            "SMTP, port 2525, encrypted with STARTTLS",
        );
        expect(receivedText("SMTP", null, false)).toBe("SMTP, not encrypted");
        expect(receivedText("Web", null, true)).toBe(
            "Web interface, encrypted with HTTPS",
        );
        expect(receivedText("Web", null, false)).toBe(
            "Web interface, not encrypted",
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

describe("messages.compose", () => {
    it("names who an email went to, and how many more", () => {
        expect(messages.compose.whom("Tomás Reis", 0)).toBe("Tomás Reis");
        expect(messages.compose.whom("Tomás Reis", 2)).toBe(
            "Tomás Reis and 2 more",
        );
        expect(messages.compose.sent("Tomás Reis")).toBe("Sent to Tomás Reis");
    });

    it("names a file that couldn't be attached", () => {
        expect(messages.compose.remove("menu.pdf")).toBe("Remove menu.pdf");
        expect(messages.compose.tooLarge("menu.pdf")).toBe(
            "menu.pdf is too large to attach.",
        );
        expect(messages.compose.uploadFailed("menu.pdf")).toBe(
            "menu.pdf couldn't be attached. Try again.",
        );
    });
});

describe("messages.reply", () => {
    it("says who a reply goes to, and that one isn't sent yet", () => {
        expect(messages.reply.replyTo(["Tomás Reis"])).toBe(
            "Reply to Tomás Reis",
        );
        expect(messages.reply.replyTo(["Bo", "Cy", "Di"])).toBe(
            "Reply to Bo, Cy and Di",
        );
        expect(messages.reply.yours("reply", ["Tomás Reis"])).toBe(
            "Your reply to Tomás Reis, not sent yet",
        );
        expect(messages.reply.yours("all", ["Tomás Reis"])).toBe(
            "Your reply all to Tomás Reis, not sent yet",
        );
        expect(messages.reply.yours("forward", ["Tomás Reis"])).toBe(
            "Your forward, not sent yet",
        );
        expect(messages.reply.toLine(["Tomás Reis"], [])).toBe("To Tomás Reis");
        expect(
            messages.reply.toLine(["Tomás Reis", "Bo"], ["Sofia", "Ravi"]),
        ).toBe("To Tomás Reis and Bo, Cc Sofia and Ravi");
        expect(messages.reply.diverted("ana@corp.example")).toBe(
            "Replies go to another address than the sender's, ana@corp.example.",
        );
    });
});

describe("messages.delivery", () => {
    const NOW = new Date(2026, 11, 20, 12, 0).getTime();
    const UNTIL = new Date(2026, 11, 23, 12, 0).getTime();

    it("tells how a sent email was handled", () => {
        expect(messages.delivery.acceptedText("nora@example.com")).toBe(
            "From nora@example.com, signed in",
        );
        expect(messages.delivery.signedText("example.com")).toBe(
            "DKIM, for example.com",
        );
        expect(messages.delivery.deliveredTo("mx.example.com", true)).toBe(
            "To mx.example.com, encrypted with STARTTLS",
        );
        expect(messages.delivery.deliveredTo("mx.example.com", false)).toBe(
            "To mx.example.com, not encrypted",
        );
    });

    it.each([
        [NOW + 1000, "1 minute"],
        [NOW + 60 * 1000, "1 minute"],
        [NOW + 15 * 60 * 1000, "15 minutes"],
        [NOW + 59 * 60 * 1000, "59 minutes"],
        [NOW + 60 * 60 * 1000, "1 hour"],
        [NOW + 5 * 60 * 60 * 1000, "5 hours"],
    ])("tells when a delivery is tried again: %i in %s", (at, wait) => {
        expect(messages.delivery.nextTry(at, UNTIL, NOW)).toBe(
            `Next try in ${wait}, until 23 December.`,
        );
    });

    it.each([NOW, NOW - 1, NOW - 60 * 60 * 1000])(
        "tells that a delivery whose time came is being tried: %i",
        (at) => {
            expect(messages.delivery.nextTry(at, UNTIL, NOW)).toBe(
                "Trying again now, until 23 December.",
            );
        },
    );
});
