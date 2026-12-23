import { describe, expect, it } from "vitest";
import type { ConversationView } from "../api/types";
import { messages } from "../strings/messages";
import { NOW, conversation, message } from "../test/mail";
import {
    answeredOf,
    bodyOf,
    busy,
    docked,
    draftOf,
    draftReducer,
    emptyDraft,
    initialDraft,
    nameOf,
    divertedOf,
    fullOf,
    onceOf,
    othersOf,
    peopleOf,
    prefixed,
    quoteOf,
    recipients,
    recipientsOf,
    repliedOf,
    replyDraft,
    valid,
    written,
} from "./draft";
import type { Draft, DraftState } from "./draft";

const ME = "nora@example.com";

const SOFIA = { name: "Sofia Marchetti", address: "sofia@example.com" };
const RAVI = { name: "Ravi Menon", address: "ravi@example.com" };

/**
 * The conversation about the menu: Tomás wrote to Nora, Sofia and Ravi,
 * and Nora answered him.
 */
const MENU: ConversationView = {
    thread: "menu",
    earlier: 0,
    messages: [
        message({
            id: "menu-1",
            to: [{ name: "Nora Vale", address: ME }, SOFIA],
            cc: [RAVI],
            subject: "Menu for Saturday",
        }),
        message({
            id: "menu-2",
            from: { name: "Nora Vale", address: ME },
            to: [{ name: "Tomás Reis", address: "tomas@northpier.example" }],
            subject: "Re: Menu for Saturday",
        }),
    ],
};

/**
 * A reply being written in place, under the conversation about the menu.
 */
const reply = (fields: Partial<Draft> = {}): Draft =>
    emptyDraft({
        to: "Tomás Reis <tomas@northpier.example>",
        subject: "Re: Menu for Saturday",
        mode: "reply",
        thread: "menu",
        replyTo: "menu-1",
        inline: true,
        ...fields,
    });

const state = (fields: Partial<DraftState> = {}): DraftState => ({
    ...initialDraft(),
    ...fields,
});

describe("initialDraft", () => {
    it("starts without a draft, the compose window ready to open", () => {
        expect(initialDraft()).toEqual({ window: "open", invalid: false });
    });
});

describe("emptyDraft", () => {
    it("starts a new email with nothing in it, unless told otherwise", () => {
        expect(emptyDraft()).toEqual({
            to: "",
            cc: "",
            bcc: "",
            subject: "",
            body: "",
            copies: false,
            inline: false,
            folded: false,
            uploads: [],
        });
        expect(emptyDraft({ to: "ravi@example.com" }).to).toBe(
            "ravi@example.com",
        );
    });
});

describe("busy", () => {
    it.each([
        ["no draft", undefined],
        ["an empty draft", emptyDraft()],
        ["blank text", emptyDraft({ body: " \n " })],
        ["a reply with its address alone", reply()],
        ["a reply with its subject alone", reply({ subject: "Re: x" })],
    ])("lets go of %s", (_, draft) => {
        expect(busy(draft)).toBe(false);
    });

    it.each([
        ["text", reply({ body: "Fish for everyone." })],
        [
            "a file",
            reply({
                uploads: [
                    {
                        id: "u",
                        name: "menu.pdf",
                        content_type: "application/pdf",
                        size: 1,
                    },
                ],
            }),
        ],
        ["an address of a new email", emptyDraft({ to: "ravi@example.com" })],
        ["a subject of a new email", emptyDraft({ subject: "Saturday" })],
        ["an address of a forward", reply({ mode: "forward", to: "a@b" })],
    ])("keeps a draft with %s", (_, draft) => {
        expect(busy(draft)).toBe(true);
    });
});

describe("written", () => {
    it("writes a person with their name, and an address alone without one", () => {
        expect(written("Ravi Menon", "ravi@example.com")).toBe(
            "Ravi Menon <ravi@example.com>",
        );
        expect(written("", "ravi@example.com")).toBe("ravi@example.com");
    });

    it("quotes a name that holds what would split or end it", () => {
        expect(written("Menon, Ravi", "ravi@example.com")).toBe(
            '"Menon, Ravi" <ravi@example.com>',
        );
        expect(written('Ravi "R" M\\enon', "ravi@example.com")).toBe(
            '"Ravi \\"R\\" M\\\\enon" <ravi@example.com>',
        );
        for (const name of ["a;b", "a<b", "a>b", "a@b"]) {
            expect(written(name, "c@d.e")).toBe(`"${name}" <c@d.e>`);
        }
    });

    it("writes quoted names that a field splits back into one recipient each", () => {
        const field = [
            written("Doe, John", "john@example.com"),
            written('Ravi "R"; Menon', "ravi@example.com"),
        ].join(", ");

        expect(recipients(field)).toEqual([
            '"Doe, John" <john@example.com>',
            '"Ravi \\"R\\"; Menon" <ravi@example.com>',
        ]);
        expect(valid(field)).toBe(true);
    });
});

describe("nameOf", () => {
    it("names a person by their name, or else their address", () => {
        expect(nameOf(SOFIA)).toBe("Sofia Marchetti");
        expect(nameOf({ name: "", address: "a@b.c" })).toBe("a@b.c");
    });
});

describe("fullOf", () => {
    it("names a person with their address, or by it alone", () => {
        expect(fullOf(SOFIA)).toBe("Sofia Marchetti <sofia@example.com>");
        expect(fullOf({ name: "", address: "a@b.c" })).toBe("a@b.c");
    });

    it("leaves out what would turn the address around in a name", () => {
        expect(
            fullOf({
                name: "Ana\u202E\u2066 Costa",
                address: "ana@evil.example",
            }),
        ).toBe("Ana Costa <ana@evil.example>");
    });
});

describe("onceOf", () => {
    it("keeps each person once, whatever the case of their address, and none of those besides", () => {
        expect(
            onceOf([SOFIA, RAVI, { name: "", address: "SOFIA@example.com" }]),
        ).toEqual([SOFIA, RAVI]);
        expect(
            onceOf([SOFIA, RAVI], [{ name: "", address: "Ravi@Example.com" }]),
        ).toEqual([SOFIA]);
    });
});

describe("recipients", () => {
    it("splits a field by its commas and semicolons, leaving out the blanks", () => {
        expect(recipients(" a@b.c, Ravi <ravi@example.com>; ,d@e ")).toEqual([
            "a@b.c",
            "Ravi <ravi@example.com>",
            "d@e",
        ]);
        expect(recipients("")).toEqual([]);
    });

    it("leaves a comma inside quotes alone", () => {
        expect(
            recipients('"Menon, Ravi" <ravi@example.com>, sofia@example.com'),
        ).toEqual(['"Menon, Ravi" <ravi@example.com>', "sofia@example.com"]);
    });

    it("keeps a quote escaped inside quotes, and a backslash outside them", () => {
        expect(recipients('"a \\", b" <a@b.c>, c\\d@e.f, g@h')).toEqual([
            '"a \\", b" <a@b.c>',
            "c\\d@e.f",
            "g@h",
        ]);
    });
});

describe("recipientsOf", () => {
    it("names each address once, in the first field that has it", () => {
        expect(
            recipientsOf(
                emptyDraft({
                    to: "Bo <bo@b.example>, BO@b.example",
                    cc: "bo@b.example, cy@b.example",
                    bcc: "Cy <CY@b.example>",
                }),
            ),
        ).toEqual({
            to: ["Bo <bo@b.example>"],
            cc: ["cy@b.example"],
            bcc: [],
        });
    });
});

describe("valid", () => {
    it.each([
        "ravi@example.com",
        "user@localhost",
        "Ravi Menon <ravi@example.com>",
        '"Menon, Ravi" <ravi@example.com>, sofia@example.com',
    ])("takes %s", (value) => {
        expect(valid(value)).toBe(true);
    });

    it.each([
        "",
        " , ",
        "ravi",
        "ravi@",
        "@example.com",
        "Ravi <>",
        "ravi@example.com, sofia",
        "two words@example.com",
    ])("refuses '%s'", (value) => {
        expect(valid(value)).toBe(false);
    });
});

describe("prefixed", () => {
    it.each([
        ["Re", "Menu", "Re: Menu"],
        ["Re", "Re: Re: Menu", "Re: Menu"],
        ["Re", "RE: fwd: Menu", "Re: Menu"],
        ["Fwd", "Re: Menu", "Fwd: Menu"],
        ["Fwd", "Fw: Menu", "Fwd: Menu"],
        ["Re", "", "Re: "],
    ] as const)("adds %s to '%s' once", (prefix, subject, text) => {
        expect(prefixed(prefix, subject)).toBe(text);
    });
});

describe("quoteOf", () => {
    it("writes the forwarded email with who it is from, when and its subject", () => {
        expect(quoteOf(MENU.messages[0], "Yesterday, 17:42")).toBe(
            [
                "---------- Forwarded message ----------",
                "From: Tomás Reis <tomas@northpier.example>",
                "Date: Yesterday, 17:42",
                "Subject: Menu for Saturday",
                "",
                "Perfect. Then this is the plan.\n\nSee you at eight!",
            ].join("\n"),
        );
    });
});

describe("answeredOf", () => {
    it("answers the newest email that isn't the user's own", () => {
        expect(answeredOf(MENU, ME).id).toBe("menu-1");
    });

    it("answers the newest email when all are the user's own", () => {
        expect(answeredOf(MENU, "tomas@northpier.example").id).toBe("menu-2");
        expect(
            answeredOf(
                { ...MENU, thread: "x", messages: [MENU.messages[1]] },
                ME,
            ).id,
        ).toBe("menu-2");
    });
});

describe("repliedOf", () => {
    it("answers the sender of an email", () => {
        expect(repliedOf(MENU.messages[0], ME)).toEqual([
            { name: "Tomás Reis", address: "tomas@northpier.example" },
        ]);
    });

    it("answers the people an email of the user's own went to", () => {
        expect(repliedOf(MENU.messages[1], ME)).toEqual([
            { name: "Tomás Reis", address: "tomas@northpier.example" },
        ]);
    });

    it("answers those the sender asked replies to go to, rather than the sender", () => {
        const asked = message({ reply_to: [SOFIA, RAVI] });

        expect(repliedOf(asked, ME)).toEqual([SOFIA, RAVI]);
        expect(
            repliedOf({ ...MENU.messages[1], reply_to: [SOFIA] }, ME),
        ).toEqual(MENU.messages[1].to);
    });

    it("answers the user's own email to nobody else as the user", () => {
        const alone = message({
            from: { name: "Nora Vale", address: ME },
            to: [],
        });

        expect(repliedOf(alone, ME)).toEqual([alone.from]);
    });

    it("answers each person once, and knows the user whatever the case of their address", () => {
        const twice = { name: "Sofia", address: "Sofia@Example.com" };

        expect(
            repliedOf(message({ reply_to: [SOFIA, twice, RAVI] }), ME),
        ).toEqual([SOFIA, RAVI]);
        expect(
            repliedOf(
                message({
                    from: { name: "Nora Vale", address: ME },
                    to: [SOFIA, twice],
                }),
                "Nora@Example.com",
            ),
        ).toEqual([SOFIA]);
    });
});

describe("divertedOf", () => {
    const from = { name: "Ana Costa", address: "ana@corp.example" };

    it("tells the replies that go to another address than the sender's", () => {
        const evil = { name: "Ana Costa", address: "ana@evil.example" };

        expect(divertedOf(message({ from, reply_to: [evil] }), ME)).toBe(true);
        expect(divertedOf(message({ from, reply_to: [from, evil] }), ME)).toBe(
            true,
        );
    });

    it("doesn't tell those that go to the sender, nor those of the user's own email", () => {
        expect(divertedOf(message({ from }), ME)).toBe(false);
        expect(
            divertedOf(
                message({
                    from,
                    reply_to: [{ name: "", address: "ANA@corp.example" }],
                }),
                ME,
            ),
        ).toBe(false);
        expect(divertedOf(MENU.messages[1], ME)).toBe(false);
    });
});

describe("othersOf", () => {
    it("names everyone an email went to but the user and who a reply goes to", () => {
        expect(othersOf(MENU.messages[0], ME)).toEqual([SOFIA, RAVI]);
        expect(othersOf(message(), ME)).toEqual([]);
    });

    it("names the Cc of an email of the user's own, its recipients answered already", () => {
        const own = message({
            from: { name: "Nora Vale", address: ME },
            to: [SOFIA],
            cc: [RAVI, { name: "Nora Vale", address: ME }],
        });

        expect(othersOf(own, ME)).toEqual([RAVI]);
    });

    it("names once someone both in To and Cc, whatever the case of their address", () => {
        const both = message({
            to: [{ name: "Nora Vale", address: "NORA@example.com" }, RAVI],
            cc: [{ name: "Ravi", address: "Ravi@Example.com" }, SOFIA],
        });

        expect(othersOf(both, ME)).toEqual([RAVI, SOFIA]);
    });
});

describe("peopleOf", () => {
    it("names who wrote and who was written to, once each, without the user", () => {
        expect(
            peopleOf(
                [
                    conversation(
                        "a",
                        {},
                        { to: [{ name: "Nora Vale", address: ME }, SOFIA] },
                    ),
                    undefined,
                    conversation(
                        "b",
                        {},
                        { to: [RAVI, { name: "", address: "" }] },
                    ),
                    conversation(
                        "c",
                        {},
                        {
                            from: { name: "Nora Vale", address: ME },
                            to: [SOFIA],
                        },
                    ),
                ],
                ME,
            ),
        ).toEqual([
            { name: "Tomás Reis", address: "tomas@northpier.example" },
            SOFIA,
            RAVI,
        ]);
    });

    it("leaves out the emails sent by machines", () => {
        expect(
            peopleOf([conversation("a", {}, { automatic: true })], ME),
        ).toEqual([]);
    });
});

describe("replyDraft", () => {
    it("answers the sender of the email, in its conversation", () => {
        expect(replyDraft("reply", MENU, ME, NOW)).toEqual(
            emptyDraft({
                to: "Tomás Reis <tomas@northpier.example>",
                subject: "Re: Menu for Saturday",
                mode: "reply",
                thread: "menu",
                who: "Tomás Reis",
                replyTo: "menu-1",
                inline: true,
            }),
        );
    });

    it("answers everyone, with the others in Cc", () => {
        const draft = replyDraft("all", MENU, ME, NOW);

        expect(draft.mode).toBe("all");
        expect(draft.cc).toBe(
            "Sofia Marchetti <sofia@example.com>, Ravi Menon <ravi@example.com>",
        );
    });

    it("answers a sender whose name has a comma, as one recipient that can be sent", () => {
        const doe = { name: "Doe, John", address: "john@example.com" };
        const draft = replyDraft(
            "reply",
            { ...MENU, messages: [message({ id: "x-1", from: doe })] },
            ME,
            NOW,
        );

        expect(draft.to).toBe('"Doe, John" <john@example.com>');
        expect(draft.who).toBe("Doe, John");
        expect(valid(draft.to)).toBe(true);
    });

    it("answers those the sender asked replies to go to, and everyone else in Cc", () => {
        const asked = {
            ...MENU,
            messages: [
                message({
                    id: "x-1",
                    reply_to: [SOFIA],
                    to: [{ name: "Nora Vale", address: ME }, RAVI],
                }),
            ],
        };

        expect(replyDraft("all", asked, ME, NOW)).toMatchObject({
            to: "Sofia Marchetti <sofia@example.com>",
            cc: "Ravi Menon <ravi@example.com>",
            who: "Sofia Marchetti",
        });
    });

    it("answers the sender alone when there is nobody else", () => {
        const alone = {
            thread: "x",
            messages: [message({ id: "x-1" })],
            earlier: 0,
        };

        expect(replyDraft("all", alone, ME, NOW)).toMatchObject({
            mode: "reply",
            cc: "",
        });
    });

    it("forwards the email to nobody yet, quoting it, with its files", () => {
        const draft = replyDraft("forward", MENU, ME, NOW);

        expect(draft).toMatchObject({
            to: "",
            subject: "Fwd: Menu for Saturday",
            mode: "forward",
            forward: "menu-1",
            quote: quoteOf(
                MENU.messages[0],
                messages.mail.messageTime(MENU.messages[0].date, NOW),
            ),
        });
        expect(draft.replyTo).toBeUndefined();
    });

    it("answers the user's own email to the people it went to", () => {
        const sent = {
            thread: "sent",
            earlier: 0,
            messages: [
                message({
                    id: "sent-1",
                    from: { name: "Nora Vale", address: ME },
                    to: [SOFIA, RAVI],
                }),
            ],
        };

        expect(replyDraft("reply", sent, ME, NOW)).toMatchObject({
            to: "Sofia Marchetti <sofia@example.com>, Ravi Menon <ravi@example.com>",
            who: "Sofia Marchetti",
            replyTo: "sent-1",
        });
    });

    it("names who an email without a name is from by their address", () => {
        const plain = {
            thread: "x",
            messages: [message({ from: { name: "", address: "a@b.c" } })],
            earlier: 0,
        };

        expect(replyDraft("reply", plain, ME, NOW)).toMatchObject({
            to: "a@b.c",
            who: "a@b.c",
        });
    });

    it("keeps the text, the files and who a forward goes to as the mode changes", () => {
        const uploads = [
            {
                id: "u",
                name: "menu.pdf",
                content_type: "application/pdf",
                size: 1,
            },
        ];
        const forward = reply({
            mode: "forward",
            to: "ravi@example.com",
            body: "For you.",
            uploads,
        });

        expect(replyDraft("forward", MENU, ME, NOW, forward)).toMatchObject({
            to: "ravi@example.com",
            body: "For you.",
            uploads,
        });
        expect(replyDraft("reply", MENU, ME, NOW, forward)).toMatchObject({
            to: "Tomás Reis <tomas@northpier.example>",
            body: "For you.",
            uploads,
        });
        expect(
            replyDraft("forward", MENU, ME, NOW, reply({ to: "x@y" })).to,
        ).toBe("");
    });

    it("starts over when the draft was of another conversation or not in place", () => {
        const elsewhere = reply({ thread: "other", body: "Other text." });
        const docked = reply({ inline: false, body: "Docked text." });

        expect(replyDraft("reply", MENU, ME, NOW, elsewhere).body).toBe("");
        expect(replyDraft("reply", MENU, ME, NOW, docked).body).toBe("");
    });
});

describe("bodyOf", () => {
    it("sends the text as it was written", () => {
        expect(bodyOf(reply({ body: "Fish.\n" }))).toBe("Fish.\n");
    });

    it("sends a forward with the email it quotes under the text", () => {
        expect(bodyOf(reply({ body: " For you. ", quote: "Quoted" }))).toBe(
            "For you.\n\nQuoted",
        );
        expect(bodyOf(reply({ body: " ", quote: "Quoted" }))).toBe("Quoted");
    });
});

describe("docked", () => {
    it("moves a reply into the compose window, showing its Cc", () => {
        expect(docked(reply({ cc: "ravi@example.com", folded: true }))).toEqual(
            reply({
                cc: "ravi@example.com",
                copies: true,
                inline: false,
                folded: false,
            }),
        );
        expect(docked(reply()).copies).toBe(false);
        expect(docked(reply({ bcc: "a@b" })).copies).toBe(true);
    });

    it("turns the quote of a forward into text, under two lines to write in", () => {
        expect(docked(reply({ quote: "Quoted" }))).toMatchObject({
            body: "\n\nQuoted",
            quote: undefined,
        });
        expect(docked(reply({ body: "For you.", quote: "Quoted" })).body).toBe(
            "For you.\n\nQuoted",
        );
    });
});

describe("draftOf", () => {
    it("reads back a draft kept on the server", () => {
        const draft = reply({
            cc: "a@b",
            bcc: "c@d",
            body: "Fish.",
            copies: true,
            who: "Tomás Reis",
            forward: "menu-1",
            quote: "Quoted",
            uploads: [
                {
                    id: "u",
                    name: "menu.pdf",
                    content_type: "application/pdf",
                    size: 1,
                },
            ],
            inline: false,
        });

        expect(draftOf(JSON.parse(JSON.stringify(draft)))).toEqual(draft);
    });

    it.each([null, undefined, "text", 3, [], true])(
        "reads nothing from %s",
        (value) => {
            expect(draftOf(value)).toBeUndefined();
        },
    );

    it("takes only the fields a draft has, each of its type", () => {
        expect(
            draftOf({
                to: 3,
                body: "Fish.",
                mode: "shout",
                copies: "yes",
                inline: true,
                folded: true,
                uploads: [
                    null,
                    { id: 1, name: "x", size: 1 },
                    {
                        id: "u",
                        name: "menu.pdf",
                        content_type: "application/pdf",
                        size: 1,
                    },
                    { id: "v", name: "x", size: 1 },
                    {
                        id: "w",
                        name: "x",
                        content_type: "text/plain",
                        size: 1,
                        path: "/etc",
                    },
                ],
                script: "<b>",
            }),
        ).toEqual(
            emptyDraft({
                body: "Fish.",
                uploads: [
                    {
                        id: "u",
                        name: "menu.pdf",
                        content_type: "application/pdf",
                        size: 1,
                    },
                    { id: "w", name: "x", content_type: "text/plain", size: 1 },
                ],
            }),
        );
        expect(draftOf({ uploads: "all" })?.uploads).toEqual([]);
    });
});

describe("draftReducer", () => {
    it("starts a new email in the open compose window", () => {
        const draft = emptyDraft({ to: "a@b" });

        expect(
            draftReducer(state({ window: "small", invalid: true }), {
                type: "compose",
                draft,
            }),
        ).toEqual({ draft, window: "open", invalid: false });
    });

    it("answers in place, keeping how the window is", () => {
        const draft = reply();

        expect(
            draftReducer(state({ window: "big", invalid: true }), {
                type: "reply",
                draft,
            }),
        ).toEqual({ draft, window: "big", invalid: false });
    });

    it("changes the draft, forgetting a refused address once it changes", () => {
        const refused = state({ draft: reply(), invalid: true });

        const typed = draftReducer(refused, {
            type: "change",
            change: { body: "Fish." },
        });
        expect(typed.draft?.body).toBe("Fish.");
        expect(typed.invalid).toBe(true);

        const fixed = draftReducer(refused, {
            type: "change",
            change: { to: "a@b" },
        });
        expect(fixed.draft?.to).toBe("a@b");
        expect(fixed.invalid).toBe(false);
    });

    it("changes nothing without a draft", () => {
        const empty = state();

        expect(
            draftReducer(empty, { type: "change", change: { body: "x" } }),
        ).toBe(empty);
    });

    it("folds and unfolds a reply in place, and nothing else", () => {
        const folded = draftReducer(state({ draft: reply() }), {
            type: "fold",
            folded: true,
        });
        expect(folded.draft?.folded).toBe(true);

        const docked = state({ draft: emptyDraft() });
        expect(draftReducer(docked, { type: "fold", folded: true })).toBe(
            docked,
        );
    });

    it("minimises, opens and maximises the compose window", () => {
        expect(
            draftReducer(state(), { type: "window", window: "big" }).window,
        ).toBe("big");
    });

    it("pops a reply out into the open compose window", () => {
        const popped = draftReducer(
            state({
                draft: reply({ body: "Fish.", quote: "Q" }),
                window: "small",
            }),
            { type: "pop" },
        );

        expect(popped.window).toBe("open");
        expect(popped.draft).toMatchObject({
            body: "Fish.\n\nQ",
            inline: false,
        });

        const docked = state({ draft: emptyDraft() });
        expect(draftReducer(docked, { type: "pop" })).toBe(docked);
    });

    it("keeps a reply with text as a minimised draft when another email shows", () => {
        const left = draftReducer(state({ draft: reply({ body: "Fish." }) }), {
            type: "leave",
            thread: "other",
        });

        expect(left.window).toBe("small");
        expect(left.draft).toMatchObject({ body: "Fish.", inline: false });
    });

    it("lets go of a reply without text when another email shows", () => {
        expect(
            draftReducer(state({ draft: reply(), invalid: true }), {
                type: "leave",
                thread: null,
            }),
        ).toEqual(state());
    });

    it("keeps a reply while its email shows, and a draft that isn't in place", () => {
        const here = state({ draft: reply() });
        const docked = state({ draft: emptyDraft() });

        expect(draftReducer(here, { type: "leave", thread: "menu" })).toBe(
            here,
        );
        expect(draftReducer(docked, { type: "leave", thread: "x" })).toBe(
            docked,
        );
    });

    it("marks the address as refused", () => {
        expect(
            draftReducer(state(), { type: "invalid", invalid: true }).invalid,
        ).toBe(true);
    });

    it("drops the draft", () => {
        expect(
            draftReducer(state({ draft: reply(), invalid: true }), {
                type: "drop",
            }),
        ).toEqual(state());
    });

    it("brings back a draft as it was", () => {
        const before = state({ draft: reply(), window: "big" });

        expect(draftReducer(state(), { type: "restore", state: before })).toBe(
            before,
        );
    });
});
