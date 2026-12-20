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
