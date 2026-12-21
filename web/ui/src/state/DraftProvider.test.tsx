import {
    act,
    render,
    renderHook,
    screen,
    waitFor,
} from "@testing-library/react";
import { useLayoutEffect } from "react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ConversationView } from "../api/types";
import { messages } from "../strings/messages";
import { NORA, fakeApi } from "../test/api";
import type { Routes } from "../test/api";
import { conversation, message, page } from "../test/mail";
import { endTransitions, fakeTransitions } from "../test/motion";
import { emptyDraft } from "./draft";
import {
    DraftProvider,
    PENDING_TIME,
    SAVE_REST,
    SAVE_RETRY,
    useDraft,
    whomOf,
} from "./DraftProvider";
import { MailProvider, useMail } from "./MailProvider";
import { move } from "./motion";
import { PreferencesProvider } from "./PreferencesProvider";
import { SessionProvider, useSession } from "./SessionProvider";
import { ToastProvider, useToast } from "./ToastProvider";

const kept: {
    drafting?: ReturnType<typeof useDraft>;
    mail?: ReturnType<typeof useMail>;
    toast?: ReturnType<typeof useToast>;
} = {};

/**
 * Shows the draft, the replies shown at once and the toast, and keeps
 * them for the test to act on.
 */
function Probe() {
    const drafting = useDraft();
    const mail = useMail();
    const toasting = useToast();
    useLayoutEffect(() => {
        kept.drafting = drafting;
        kept.mail = mail;
        kept.toast = toasting;
    });
    const { draft, window, invalid } = drafting.state;
    return (
        <>
            <output data-testid="current">{mail.current ?? ""}</output>
            <output data-testid="draft">
                {draft
                    ? `${draft.inline ? "inline" : "docked"} ${draft.folded ? "folded " : ""}${draft.mode ?? "new"} [${draft.to}] [${draft.body}]`
                    : "none"}
            </output>
            <output data-testid="window">{`${window} ${invalid}`}</output>
            <output data-testid="pending">
                {drafting.pending
                    .map((each) => `${each.id}@${each.thread}`)
                    .join(",")}
            </output>
            <output data-testid="toast">{toasting.toast?.text ?? ""}</output>
            <output data-testid="recalled">{drafting.recalled}</output>
        </>
    );
}

const text = (id: string) => screen.getByTestId(id).textContent;

const SOFIA = { name: "Sofia Marchetti", address: "sofia@example.com" };
const RAVI = { name: "Ravi Menon", address: "ravi@example.com" };

/**
 * The conversation a, whose email went to Nora, Sofia and Ravi.
 */
const A: ConversationView = {
    thread: "a",
    earlier: 0,
    messages: [
        message({
            id: "a-1",
            thread: "a",
            to: [{ name: "Nora Vale", address: NORA.address }, SOFIA],
            cc: [RAVI],
        }),
    ],
};

const UPLOAD = {
    id: "u",
    name: "menu.pdf",
    content_type: "application/pdf",
    size: 2048,
};

/**
 * A server whose inbox holds a and b, without a draft kept, that sends
 * and uploads what it is given, with routes that can be replaced.
 */
const server = (routes: Routes = {}) =>
    fakeApi({
        "GET /api/session": () => [200, NORA],
        "GET /api/counts": () => [200, { folders: {}, kinds: {} }],
        "GET /api/conversations": () => [
            200,
            page([conversation("a"), conversation("b")]),
        ],
        "GET /api/conversations/a": () => [200, A],
        "GET /api/conversations/b": () => [
            200,
            { thread: "b", messages: [message({ id: "b-1", thread: "b" })] },
        ],
        "GET /api/draft": () => [200, { draft: null }],
        "PUT /api/draft": () => [200, {}],
        "DELETE /api/draft": () => [200, {}],
        "POST /api/send": () => [
            200,
            { id: "sent-1", send_at: Date.now() + 6000, wait: 6000 },
        ],
        "POST /api/send/sent-1/undo": () => [200, {}],
        "POST /api/uploads": () => [200, UPLOAD],
        "DELETE /api/uploads/u": () => [200, {}],
        ...routes,
    });

/**
 * Holds the mailbox back until the user is signed in, as the app does.
 */
function SignedIn({ children }: { children: ReactNode }) {
    const { status } = useSession();
    return status === "signedIn" ? children : <p>{status}</p>;
}

/**
 * Renders the draft and waits for the first conversation to show, the
 * draft kept on the server asked for.
 */
const ready = async () => {
    render(
        <SessionProvider>
            <SignedIn>
                <PreferencesProvider>
                    <ToastProvider>
                        <MailProvider>
                            <DraftProvider>
                                <Probe />
                            </DraftProvider>
                        </MailProvider>
                    </ToastProvider>
                </PreferencesProvider>
            </SignedIn>
        </SessionProvider>,
    );
    await waitFor(() => expect(text("current")).toBe("a"));
};

/**
 * The requests made to a path, by method.
 */
const made = (
    requests: ReturnType<typeof fakeApi>,
    method: string,
    path: string,
) =>
    requests.filter(
        (request) => request.method === method && request.path === path,
    );

/**
 * Starts a new email with some text, as typed in the compose window.
 */
const typed = (body = "Fish for everyone.") => {
    act(() => kept.drafting!.compose());
    act(() => kept.drafting!.change({ body }));
};

describe("whomOf", () => {
    it("names the first person an email goes to, and how many more", () => {
        expect(
            whomOf(
                emptyDraft({
                    to: "Tomás Reis <tomas@northpier.example>, ravi@example.com",
                    cc: "sofia@example.com",
                    bcc: "a@b.c",
                }),
            ),
        ).toBe("Tomás Reis and 3 more");
        expect(
            whomOf(emptyDraft({ to: '"Menon, Ravi" <ravi@example.com>' })),
        ).toBe("Menon, Ravi");
        expect(whomOf(emptyDraft({ to: "ravi@example.com" }))).toBe(
            "ravi@example.com",
        );
        expect(whomOf(emptyDraft())).toBe("");
    });
});

afterEach(endTransitions);

describe("DraftProvider", () => {
    it("brings back the draft kept on the server, minimised, as the app opens", async () => {
        server({
            "GET /api/draft": () => [
                200,
                {
                    draft: {
                        to: "ravi@example.com",
                        body: "For you.",
                        mode: "forward",
                        quote: "Quoted",
                        inline: true,
                    },
                },
            ],
        });
        await ready();

        await waitFor(() =>
            expect(text("draft")).toBe(
                "docked forward [ravi@example.com] [For you.\n\nQuoted]",
            ),
        );
        expect(text("window")).toBe("small false");
    });

    it.each([
        ["keeps none", [200, { draft: null }]],
        ["can't be asked", [500, { error: "database" }]],
    ] as const)(
        "starts without a draft when the server %s, and saves nothing",
        async (_, answer) => {
            vi.useFakeTimers({ shouldAdvanceTime: true });
            const requests = server({ "GET /api/draft": () => [...answer] });
            await ready();

            act(() => vi.advanceTimersByTime(SAVE_REST));

            expect(text("draft")).toBe("none");
            expect(made(requests, "PUT", "/api/draft")).toEqual([]);
            expect(made(requests, "DELETE", "/api/draft")).toEqual([]);
        },
    );

    it("keeps a draft started while the one on the server was asked for", async () => {
        let answer: (value: [number, unknown]) => void = () => {};
        server({
            "GET /api/draft": () =>
                new Promise((resolve) => (answer = resolve)),
        });
        await ready();

        typed("Started first.");
        await act(async () =>
            answer([200, { draft: { body: "Kept on the server." } }]),
        );

        expect(text("draft")).toBe("docked new [] [Started first.]");
    });

    it("keeps the draft on the server once the typing rests, and drops it once gone", async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        const requests = server();
        await ready();

        typed("F");
        act(() => vi.advanceTimersByTime(SAVE_REST - 1));
        act(() => kept.drafting!.change({ body: "Fish." }));
        await act(async () => vi.advanceTimersByTime(SAVE_REST));

        const saves = made(requests, "PUT", "/api/draft");
        expect(saves).toHaveLength(1);
        expect(saves[0].body).toMatchObject({ body: "Fish." });

        act(() => kept.drafting!.discard());
        await act(async () => vi.advanceTimersByTime(SAVE_REST));

        expect(made(requests, "DELETE", "/api/draft")).toHaveLength(1);
        expect(text("toast")).toBe(messages.compose.discarded);
    });

    it("saves again a while after a save failed, telling it once", async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        let refuse = true;
        const requests = server({
            "PUT /api/draft": () => (refuse ? [500, {}] : [200, {}]),
        });
        await ready();

        typed("Fish.");
        await act(async () => vi.advanceTimersByTime(SAVE_REST));

        await waitFor(() =>
            expect(text("toast")).toBe(messages.compose.notSaved),
        );
        act(() => kept.toast!.dismiss());
        await act(async () => vi.advanceTimersByTime(SAVE_RETRY));

        expect(made(requests, "PUT", "/api/draft")).toHaveLength(2);
        expect(text("toast")).toBe("");

        refuse = false;
        await act(async () => vi.advanceTimersByTime(SAVE_RETRY));
        await act(async () => vi.advanceTimersByTime(SAVE_RETRY));

        // Don't save the same draft again once saved
        expect(made(requests, "PUT", "/api/draft")).toHaveLength(3);
    });

    it("keeps a reply with text minimised when another email shows, and lets go of one without", async () => {
        server();
        await ready();

        act(() => kept.drafting!.reply("reply", A));
        act(() => kept.mail!.select("b"));
        await waitFor(() => expect(text("current")).toBe("b"));
        expect(text("draft")).toBe("none");

        act(() => kept.mail!.select("a"));
        act(() => kept.drafting!.reply("reply", A));
        act(() => kept.drafting!.change({ body: "Fish." }));
        act(() => kept.mail!.select("b"));

        await waitFor(() =>
            expect(text("draft")).toMatch(/^docked reply .* \[Fish\.\]$/),
        );
        expect(text("window")).toBe("small false");
    });

    it("lets a reply shown at once go once its time is over", async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        server();
        await ready();

        act(() => kept.drafting!.reply("reply", A));
        act(() => kept.drafting!.change({ body: "Fish." }));
        act(() => void kept.drafting!.send());
        act(() => kept.drafting!.reply("reply", A));
        act(() => kept.drafting!.change({ body: "Cake." }));
        act(() => void kept.drafting!.send());

        await waitFor(() => expect(text("pending")).toBe("sent-1@a,sent-1@a"));

        act(() => vi.advanceTimersByTime(PENDING_TIME));

        expect(text("pending")).toBe("");
    });

    it("starts a new email, and brings back the one there is when asked again", async () => {
        server();
        await ready();

        act(() => kept.drafting!.compose());
        expect(text("draft")).toBe("docked new [] []");
        expect(text("window")).toBe("open false");

        act(() => kept.drafting!.setWindow("small"));
        act(() => kept.drafting!.compose());
        expect(text("window")).toBe("open false");

        act(() => kept.drafting!.compose({ to: "ravi@example.com" }));
        expect(text("draft")).toBe("docked new [ravi@example.com] []");

        act(() => kept.drafting!.discard());
        act(() => kept.drafting!.reply("reply", A));
        act(() => kept.drafting!.fold(true));
        act(() => kept.drafting!.compose());
        expect(text("draft")).toMatch(/^inline reply/);
    });

    it("draws a change made in a move as the transition draws it", async () => {
        server();
        await ready();
        const started = fakeTransitions();

        act(() => move(() => kept.drafting!.compose(), { move: "comp" }));
        expect(text("draft")).toBe("none");

        act(() => started[0].draw());
        expect(text("draft")).toBe("docked new [] []");
    });

    it("tells to send or discard the draft with text before starting another", async () => {
        server();
        await ready();

        typed();
        act(() => kept.drafting!.setWindow("small"));
        act(() => kept.drafting!.compose({ to: "ravi@example.com" }));

        expect(text("toast")).toBe(messages.compose.held);
        expect(text("draft")).toBe("docked new [] [Fish for everyone.]");
        expect(text("window")).toBe("open false");

        act(() => kept.drafting!.discard());
        act(() => kept.drafting!.reply("reply", A));
        act(() => kept.drafting!.change({ body: "Fish." }));
        act(() => kept.drafting!.fold(true));
        act(() => kept.drafting!.compose({ to: "ravi@example.com" }));

        expect(text("draft")).toMatch(/^inline reply .* \[Fish\.\]$/);
    });

    it("answers a conversation in place, keeping the text as the mode changes", async () => {
        server();
        await ready();

        act(() => kept.drafting!.reply("all", A));
        expect(text("draft")).toBe(
            "inline all [Tomás Reis <tomas@northpier.example>] []",
        );

        act(() => kept.drafting!.change({ body: "Fish." }));
        act(() => kept.drafting!.reply("forward", A));

        expect(text("draft")).toBe("inline forward [] [Fish.]");
        expect(kept.drafting!.state.draft?.quote).toContain(
            "---------- Forwarded message ----------",
        );
    });

    it("tells to send or discard the draft with text before answering", async () => {
        server();
        await ready();

        typed();
        act(() => kept.drafting!.setWindow("small"));
        act(() => kept.drafting!.reply("reply", A));

        expect(text("toast")).toBe(messages.compose.held);
        expect(text("draft")).toBe("docked new [] [Fish for everyone.]");
        expect(text("window")).toBe("open false");
    });

    it("folds a reply, maximises the window and pops a reply out into it", async () => {
        server();
        await ready();

        act(() => kept.drafting!.reply("reply", A));
        act(() => kept.drafting!.fold(true));
        expect(text("draft")).toMatch(/^inline folded reply/);

        act(() => kept.drafting!.setWindow("big"));
        act(() => kept.drafting!.pop());

        expect(text("draft")).toMatch(/^docked reply/);
        expect(text("window")).toBe("open false");
    });

    it("discards a draft with text, bringing it back with Undo", async () => {
        server();
        await ready();

        typed();
        act(() => kept.drafting!.discard());

        expect(text("draft")).toBe("none");
        expect(text("toast")).toBe(messages.compose.discarded);

        act(() => kept.toast!.toast!.undo!());

        expect(text("draft")).toBe("docked new [] [Fish for everyone.]");
    });

    it("brings back a discarded reply minimised once its email no longer shows", async () => {
        server();
        await ready();

        act(() => kept.drafting!.reply("reply", A));
        act(() => kept.drafting!.change({ body: "Fish." }));
        act(() => kept.drafting!.discard());
        act(() => kept.mail!.select("b"));
        await waitFor(() => expect(text("current")).toBe("b"));

        act(() => kept.toast!.toast!.undo!());

        expect(text("draft")).toMatch(/^docked reply .* \[Fish\.\]$/);
        expect(text("window")).toBe("small false");
    });

    it("keeps the newer draft when Undo would bring back a discarded one", async () => {
        server();
        await ready();

        typed("One.");
        act(() => kept.drafting!.discard());
        const undo = kept.toast!.toast!.undo!;
        typed("Two.");

        act(() => undo());

        expect(text("draft")).toBe("docked new [] [Two.]");
        expect(text("toast")).toBe(messages.compose.held);
    });

    it("discards a draft without text quietly, and nothing without a draft", async () => {
        server();
        await ready();

        act(() => kept.drafting!.compose());
        act(() => kept.drafting!.discard());
        act(() => kept.drafting!.discard());

        expect(text("draft")).toBe("none");
        expect(text("toast")).toBe("");
    });

    it("sends nothing without a draft, and unfolds a folded reply instead", async () => {
        const requests = server();
        await ready();

        expect(kept.drafting!.send()).toBe(false);

        act(() => kept.drafting!.reply("reply", A));
        act(() => kept.drafting!.fold(true));
        let sent = true;
        act(() => void (sent = kept.drafting!.send()));

        expect(sent).toBe(false);
        expect(text("draft")).toMatch(/^inline reply/);
        expect(made(requests, "POST", "/api/send")).toEqual([]);
    });

    it.each([
        ["without an address", {}],
        ["with an address that isn't one", { to: "ravi" }],
        ["with a Cc that isn't an address", { to: "a@b", cc: "sofia" }],
        ["with a Bcc that isn't an address", { to: "a@b", bcc: "x@" }],
    ])("refuses a draft %s, opening the window", async (_, fields) => {
        const requests = server();
        await ready();

        act(() => kept.drafting!.compose(fields));
        act(() => kept.drafting!.setWindow("small"));
        let sent = true;
        act(() => void (sent = kept.drafting!.send()));

        expect(sent).toBe(false);
        expect(text("window")).toBe("open true");
        expect(made(requests, "POST", "/api/send")).toEqual([]);
    });

    it("keeps a refused forward in place, as the window is", async () => {
        server();
        await ready();

        act(() => kept.drafting!.setWindow("small"));
        act(() => kept.drafting!.reply("forward", A));
        act(() => void kept.drafting!.send());

        expect(text("draft")).toBe("inline forward [] []");
        expect(text("window")).toBe("small true");
    });

    it("sends a reply, showing it at once, and tells it with Undo", async () => {
        const requests = server();
        await ready();

        act(() => kept.drafting!.reply("all", A));
        act(() => kept.drafting!.change({ body: "Fish." }));
        let sent = false;
        act(() => void (sent = kept.drafting!.send()));

        expect(sent).toBe(true);
        expect(text("draft")).toBe("none");
        expect(text("pending")).toMatch(/^pending-\d+@a$/);
        expect(made(requests, "POST", "/api/send")[0].body).toEqual({
            to: ["Tomás Reis <tomas@northpier.example>"],
            cc: [
                "Sofia Marchetti <sofia@example.com>",
                "Ravi Menon <ravi@example.com>",
            ],
            bcc: [],
            subject: "Re: Menu for Saturday",
            body: "Fish.",
            reply_to: "a-1",
            uploads: [],
        });
        await waitFor(() =>
            expect(text("toast")).toBe("Sent to Tomás Reis and 2 more"),
        );
        expect(text("pending")).toBe("sent-1@a");
    });

    it("offers Undo for as long as the server holds the email, and not once it left", async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        let left = 9000;
        server({
            "POST /api/send": () => [
                200,
                { id: "sent-1", send_at: Date.now() + left, wait: left },
            ],
        });
        await ready();
        typed();
        act(() => kept.drafting!.change({ to: "ravi@example.com" }));
        act(() => void kept.drafting!.send());
        await waitFor(() => expect(text("toast")).toMatch(/^Sent to/));

        await act(async () => vi.advanceTimersByTime(8000));
        expect(kept.toast!.toast?.undo).toBeDefined();
        await act(async () => vi.advanceTimersByTime(1500));
        expect(text("toast")).toBe("");

        left = -1;
        typed();
        act(() => kept.drafting!.change({ to: "ravi@example.com" }));
        act(() => void kept.drafting!.send());

        await waitFor(() => expect(text("toast")).toMatch(/^Sent to/));
        expect(kept.toast!.toast?.undo).toBeUndefined();
    });

    it("cancels the email with Undo, bringing back its draft", async () => {
        const requests = server();
        await ready();

        act(() => kept.drafting!.reply("reply", A));
        act(() => kept.drafting!.change({ body: "Fish." }));
        act(() => void kept.drafting!.send());
        await waitFor(() => expect(text("toast")).toMatch(/^Sent to/));

        act(() => kept.toast!.toast!.undo!());

        expect(text("draft")).toMatch(/^inline reply .* \[Fish\.\]$/);
        expect(text("pending")).toBe("");
        expect(text("recalled")).toBe("1");
        expect(made(requests, "POST", "/api/send/sent-1/undo")).toHaveLength(1);
    });

    it("drops the brought back draft when Undo comes too late", async () => {
        server({
            "POST /api/send/sent-1/undo": () => [400, { error: "sent" }],
        });
        await ready();

        typed();
        act(() => kept.drafting!.change({ to: "ravi@example.com" }));
        act(() => void kept.drafting!.send());
        await waitFor(() => expect(text("toast")).toMatch(/^Sent to/));

        act(() => kept.toast!.toast!.undo!());

        await waitFor(() =>
            expect(text("toast")).toBe(messages.compose.tooLate),
        );
        expect(text("draft")).toBe("none");
    });

    it("lets the email go when Undo comes after another draft was started", async () => {
        const requests = server();
        await ready();

        act(() => kept.drafting!.compose({ to: "ravi@example.com" }));
        act(() => void kept.drafting!.send());
        await waitFor(() => expect(text("toast")).toMatch(/^Sent to/));
        const undo = kept.toast!.toast!.undo!;
        typed("Another.");

        act(() => undo());

        expect(text("draft")).toBe("docked new [] [Another.]");
        expect(text("toast")).toBe(messages.compose.held);
        expect(text("recalled")).toBe("0");
        expect(made(requests, "POST", "/api/send/sent-1/undo")).toEqual([]);
    });

    it("sends a forward with the email it quotes, showing nothing in the conversation", async () => {
        const requests = server();
        await ready();

        act(() => kept.drafting!.reply("forward", A));
        act(() =>
            kept.drafting!.change({
                to: "ravi@example.com",
                body: "For you.",
                uploads: [UPLOAD],
            }),
        );
        act(() => void kept.drafting!.send());

        const { body } = made(requests, "POST", "/api/send")[0] as {
            body: {
                body: string;
                forward: string;
                reply_to?: string;
                uploads: string[];
            };
        };
        expect(body.forward).toBe("a-1");
        expect(body.uploads).toEqual(["u"]);
        expect(body.reply_to).toBeUndefined();
        expect(body.body).toMatch(
            /^For you\.\n\n---------- Forwarded message ----------\n/,
        );
        expect(text("pending")).toBe("");
    });

    it.each([
        [
            "an address",
            [400, { error: "address" }],
            messages.compose.badAddress,
        ],
        [
            "files too large together",
            [400, { error: "size" }],
            messages.compose.filesTooLarge,
        ],
        [
            "a file that is gone",
            [400, { error: "upload" }],
            messages.compose.fileGone,
        ],
        [
            "anything else",
            [500, { error: "database" }],
            messages.compose.failed,
        ],
    ] as const)(
        "brings back the draft when the server refuses %s",
        async (_, answer, toast) => {
            server({ "POST /api/send": () => [...answer] });
            await ready();

            act(() => kept.drafting!.reply("reply", A));
            act(() => kept.drafting!.change({ body: "Fish." }));
            act(() => void kept.drafting!.send());

            await waitFor(() => expect(text("toast")).toBe(toast));
            expect(text("draft")).toMatch(/^inline reply .* \[Fish\.\]$/);
            expect(text("pending")).toBe("");
            expect(text("recalled")).toBe("1");
        },
    );

    it("attaches a file once it is uploaded", async () => {
        const requests = server();
        await ready();

        act(() => kept.drafting!.compose());
        act(() =>
            kept.drafting!.attach([
                new File(["menu"], "menu.pdf", { type: "application/pdf" }),
            ]),
        );

        await waitFor(() =>
            expect(kept.drafting!.state.draft?.uploads).toEqual([UPLOAD]),
        );
        expect(
            made(requests, "POST", "/api/uploads?name=menu.pdf"),
        ).toHaveLength(1);
    });

    it.each([
        ["too large", [413, ""], messages.compose.tooLarge("menu.pdf")],
        [
            "over its size",
            [400, { error: "size" }],
            messages.compose.tooLarge("menu.pdf"),
        ],
        [
            "one too many",
            [400, { error: "uploads" }],
            messages.compose.tooManyFiles,
        ],
        [
            "failing",
            [500, { error: "storage" }],
            messages.compose.uploadFailed("menu.pdf"),
        ],
    ] as const)("tells when a file is %s", async (_, answer, toast) => {
        server({ "POST /api/uploads": () => [...answer] });
        await ready();

        act(() => kept.drafting!.compose());
        act(() => kept.drafting!.attach([new File(["menu"], "menu.pdf")]));

        await waitFor(() => expect(text("toast")).toBe(toast));
        expect(kept.drafting!.state.draft?.uploads).toEqual([]);
    });

    it("lets go of a file uploaded after its draft is gone, on the server too", async () => {
        let answer: (value: [number, unknown]) => void = () => {};
        const requests = server({
            "POST /api/uploads": () =>
                new Promise((resolve) => (answer = resolve)),
        });
        await ready();

        act(() => kept.drafting!.compose());
        act(() => kept.drafting!.attach([new File(["menu"], "menu.pdf")]));
        act(() => kept.drafting!.discard());
        await act(async () => answer([200, UPLOAD]));

        expect(text("draft")).toBe("none");
        await waitFor(() =>
            expect(made(requests, "DELETE", "/api/uploads/u")).toHaveLength(1),
        );
    });

    it("attaches a file to its draft alone, never to one started after", async () => {
        let answer: (value: [number, unknown]) => void = () => {};
        const requests = server({
            "POST /api/uploads": () =>
                new Promise((resolve) => (answer = resolve)),
        });
        await ready();

        act(() => kept.drafting!.compose());
        act(() => kept.drafting!.attach([new File(["menu"], "menu.pdf")]));
        act(() => kept.drafting!.discard());
        act(() => kept.drafting!.reply("reply", A));
        await act(async () => answer([200, UPLOAD]));

        expect(kept.drafting!.state.draft?.uploads).toEqual([]);
        await waitFor(() =>
            expect(made(requests, "DELETE", "/api/uploads/u")).toHaveLength(1),
        );
    });

    it("keeps Send back while a file of the draft is on its way", async () => {
        const answers: ((value: [number, unknown]) => void)[] = [];
        const requests = server({
            "POST /api/uploads": () =>
                new Promise((resolve) => answers.push(resolve)),
        });
        await ready();
        act(() => kept.drafting!.compose({ to: "ravi@example.com" }));
        act(() =>
            kept.drafting!.attach([
                new File(["menu"], "menu.pdf"),
                new File(["wine"], "wine.pdf"),
            ]),
        );
        let sent = true;

        act(() => void (sent = kept.drafting!.send()));

        expect(sent).toBe(false);
        expect(text("toast")).toBe(messages.compose.uploading);
        expect(made(requests, "POST", "/api/send")).toEqual([]);

        // Hold it back still for the other of the two files
        await waitFor(() => expect(answers).toHaveLength(2));
        await act(async () => answers[0]([200, UPLOAD]));
        act(() => void (sent = kept.drafting!.send()));
        expect(sent).toBe(false);

        await act(async () => answers[1]([500, { error: "storage" }]));
        act(() => void (sent = kept.drafting!.send()));

        expect(sent).toBe(true);
        expect(made(requests, "POST", "/api/send")[0].body).toMatchObject({
            uploads: ["u"],
        });
    });

    it("attaches nothing without a draft", async () => {
        const requests = server();
        await ready();

        act(() => kept.drafting!.attach([new File(["menu"], "menu.pdf")]));

        expect(
            requests.filter((request) =>
                request.path.startsWith("/api/uploads"),
            ),
        ).toEqual([]);
    });

    it("removes a file, dropping its upload on the server even when it fails", async () => {
        const requests = server({ "DELETE /api/uploads/u": () => [500, {}] });
        await ready();

        kept.drafting!.detach("u");
        act(() => kept.drafting!.compose({ uploads: [UPLOAD] }));
        act(() => kept.drafting!.detach("u"));

        expect(kept.drafting!.state.draft?.uploads).toEqual([]);
        expect(made(requests, "DELETE", "/api/uploads/u")).toHaveLength(1);
    });
});

describe("useDraft", () => {
    it("can't be used outside a DraftProvider", () => {
        vi.spyOn(console, "error").mockImplementation(() => {});

        expect(() => renderHook(() => useDraft())).toThrow(
            "useDraft must be used inside a DraftProvider.",
        );
    });
});
