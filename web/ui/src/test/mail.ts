import type {
    Conversation,
    ConversationPage,
    Entry,
    MessageView,
} from "../api/types";

/**
 * Noon of a day in December, from which the sample times are told.
 */
export const NOW = new Date(2026, 11, 20, 12, 0).getTime();

/**
 * An email of the sample mailbox, written to Nora by Tomás unless told otherwise.
 */
export function entry(overrides: Partial<Entry> = {}): Entry {
    return {
        id: "menu-2",
        folder: "inbox",
        seen: false,
        starred: false,
        date: NOW - 60 * 60 * 1000,
        from: { name: "Tomás Reis", address: "tomas@northpier.example" },
        to: [{ name: "Nora Vale", address: "nora@example.com" }],
        cc: [],
        subject: "Menu for Saturday",
        preview: "Perfect. Then this is the plan.",
        size: 1200,
        files: 0,
        message_id: "menu-2@northpier.example",
        thread: "menu",
        kind: "people",
        automatic: false,
        ...overrides,
    };
}

/**
 * A conversation of the sample mailbox, as the list shows it.
 */
export function conversation(
    thread: string,
    overrides: Partial<Conversation> = {},
    latest: Partial<Entry> = {},
): Conversation {
    return {
        thread,
        latest: entry({ id: `${thread}-1`, thread, ...latest }),
        count: 1,
        unread: false,
        starred: false,
        files: 0,
        ...overrides,
    };
}

/**
 * A page of the list, with the conversations given, of as many as told.
 */
export function page(
    conversations: Conversation[],
    total = conversations.length,
): ConversationPage {
    return { total, conversations };
}

/**
 * An email of the sample mailbox, ready to be shown.
 */
export function message(overrides: Partial<MessageView> = {}): MessageView {
    return {
        ...entry(),
        text: "Perfect. Then this is the plan.\n\nSee you at eight!",
        html: false,
        remote: false,
        attachments: [],
        checks: { spf: "pass", dkim: "pass", dmarc: "pass" },
        received: { protocol: "SMTP", port: 2525, encrypted: true },
        route: { rule: 'domain = "example.com"', handler: "file_storage" },
        signed: null,
        deliveries: [],
        reply_to: [],
        ...overrides,
    };
}
