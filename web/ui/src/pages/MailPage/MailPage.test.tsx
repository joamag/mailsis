import {
    act,
    fireEvent,
    render,
    screen,
    waitFor,
    within,
} from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Conversation } from "../../api/types";
import { FLIGHT_TIME } from "../../components/organisms/Courier/Courier";
import { DraftProvider } from "../../state/DraftProvider";
import { MailProvider } from "../../state/MailProvider";
import { skip } from "../../state/motion";
import { VIEW_KEY } from "../../state/preferences";
import { PreferencesProvider } from "../../state/PreferencesProvider";
import { SessionProvider, useSession } from "../../state/SessionProvider";
import { ToastProvider } from "../../state/ToastProvider";
import { NORA, fakeApi } from "../../test/api";
import type { Routes } from "../../test/api";
import { FakeEventSource } from "../../test/events";
import { conversation, message, page } from "../../test/mail";
import { CARD_CLOSE, CARD_OPEN, MailPage, SEARCH_REST } from "./MailPage";

/**
 * Holds the mailbox back until the user is signed in, as the app does.
 */
function SignedIn({ children }: { children: ReactNode }) {
    const { status } = useSession();
    return status === "signedIn" ? children : <p>{status}</p>;
}

const INBOX = [
    conversation("menu", { count: 2 }),
    conversation(
        "contract",
        { files: 1 },
        {
            from: { name: "Lena Okafor", address: "lena@okafor-legal.example" },
            subject: "Can you look at the contract before noon?",
        },
    ),
    conversation(
        "build",
        {},
        {
            from: { name: "Build server", address: "builds@ci.example" },
            subject: "mailsis-smtp: every test passed",
        },
    ),
];

const VIEWS: Record<string, string> = {
    menu: "Menu for Saturday",
    contract: "Can you look at the contract before noon?",
    build: "mailsis-smtp: every test passed",
};

/**
 * A server with Nora's inbox, whose routes can be replaced.
 */
const server = (routes: Routes = {}, inbox: Conversation[] = INBOX) =>
    fakeApi({
        "GET /api/session": () => [200, NORA],
        "DELETE /api/session": () => [200, {}],
        "GET /api/counts": () => [200, { folders: { inbox: 1 }, kinds: {} }],
        "GET /api/conversations": (_, url) =>
            url.searchParams.get("q") === "nothing"
                ? [200, page([])]
                : [200, page(inbox)],
        ...Object.fromEntries(
            Object.entries(VIEWS).map(([thread, subject]) => [
                `GET /api/conversations/${thread}`,
                () => [
                    200,
                    {
                        thread,
                        messages: [
                            message({
                                id: `${thread}-1`,
                                thread,
                                subject,
                                attachments:
                                    thread === "contract"
                                        ? [
                                              {
                                                  index: 0,
                                                  name: "fish.png",
                                                  content_type: "image/png",
                                                  size: 2048,
                                                  image: true,
                                              },
                                          ]
                                        : [],
                            }),
                        ],
                    },
                ],
            ]),
        ),
        "GET /api/messages/menu-1/raw": () => [
            200,
            "Subject: Menu for Saturday\r\n\r\nPerfect.",
        ],
        "PATCH /api/conversations": () => [
            200,
            { ids: ["x-1"], folders: { "x-1": "inbox" } },
        ],
        "PATCH /api/messages": () => [200, { changed: 1 }],
        "GET /api/draft": () => [200, { draft: null }],
        "PUT /api/draft": () => [200, {}],
        "POST /api/send": () => [
            200,
            { id: "sent-1", send_at: Date.now() + 6000, wait: 6000 },
        ],
        ...routes,
    });

const renderPage = () =>
    render(
        <SessionProvider>
            <SignedIn>
                <PreferencesProvider>
                    <ToastProvider>
                        <MailProvider>
                            <DraftProvider>
                                <MailPage />
                            </DraftProvider>
                        </MailProvider>
                    </ToastProvider>
                </PreferencesProvider>
            </SignedIn>
        </SessionProvider>,
    );

/**
 * Stands in for the view transitions of the browser: each draws its new
 * screen a moment after it starts, and ends right after. Returns the moves
 * the screen made.
 */
const transitions = () => {
    const moves: string[] = [];
    document.startViewTransition = ((draw: () => void) => {
        moves.push(document.documentElement.dataset.move ?? "");
        const drawn = new Promise<void>((resolve) =>
            setTimeout(() => {
                draw();
                resolve();
            }),
        );
        return {
            ready: drawn,
            updateCallbackDone: drawn,
            finished: drawn,
            skipTransition: () => {},
        };
    }) as unknown as typeof document.startViewTransition;
    return moves;
};

/**
 * Lets the balloon fly, keeping its flights.
 */
const flights = () => {
    const made: {
        options: KeyframeAnimationOptions;
        animation: { onfinish: (() => void) | null; cancel: () => void };
    }[] = [];
    HTMLElement.prototype.animate = function (_, options) {
        const animation = { onfinish: null, cancel: vi.fn() };
        made.push({
            options: options as KeyframeAnimationOptions,
            animation,
        });
        return animation as unknown as Animation;
    };
    return made;
};

afterEach(async () => {
    skip();
    await new Promise((resolve) => setTimeout(resolve));
    Reflect.deleteProperty(document, "startViewTransition");
    Reflect.deleteProperty(HTMLElement.prototype, "animate");
});

const subject = () => document.querySelector("article h2")?.textContent ?? "";

const press = (key: string) => fireEvent.keyDown(document.body, { key });

/**
 * Renders the page and waits for the first conversation beside the list.
 */
const opened = async () => {
    renderPage();
    await waitFor(() => expect(subject()).toBe("Menu for Saturday"));
};

describe("MailPage", () => {
    it("opens on the inbox in Split, with the first conversation beside the list", async () => {
        const requests = server();
        await opened();

        expect(document.title).toBe("Inbox · Mailsis");
        expect(
            screen.getByRole("navigation", { name: "Folders" }),
        ).toBeInTheDocument();
        expect(screen.getByText("1 of 3")).toBeInTheDocument();
        expect(
            screen.queryByRole("button", { name: "Back to the list" }),
        ).not.toBeInTheDocument();
        expect(requests.map((request) => request.path)).toContain(
            "/api/conversations/menu",
        );
    });

    it("moves through the conversations with J, K and the arrows", async () => {
        server();
        await opened();

        press("j");
        await waitFor(() => expect(subject()).toBe(VIEWS.contract));
        press("ArrowDown");
        await waitFor(() => expect(subject()).toBe(VIEWS.build));
        press("k");
        await waitFor(() => expect(subject()).toBe(VIEWS.contract));
        press("ArrowUp");

        await waitFor(() => expect(subject()).toBe(VIEWS.menu));
    });

    it("moves with the buttons of the toolbar too", async () => {
        server();
        await opened();

        fireEvent.click(screen.getByRole("button", { name: "Next email" }));
        await waitFor(() => expect(subject()).toBe(VIEWS.contract));
        fireEvent.click(screen.getByRole("button", { name: "Previous email" }));

        await waitFor(() => expect(subject()).toBe(VIEWS.menu));
    });

    it("shows a row chosen in the list beside it", async () => {
        server();
        await opened();

        fireEvent.click(
            screen.getByRole("button", { name: /^Open mailsis-smtp/ }),
        );

        await waitFor(() => expect(subject()).toBe(VIEWS.build));
    });

    it("archives with E, and puts it back with Undo", async () => {
        const requests = server();
        await opened();

        press("e");

        await waitFor(() => expect(subject()).toBe(VIEWS.contract));
        const toast = await screen.findByRole("status");
        expect(toast).toHaveTextContent("Archived");

        fireEvent.click(within(toast).getByRole("button", { name: "Undo" }));

        await waitFor(() => expect(subject()).toBe(VIEWS.menu));
        expect(screen.queryByRole("status")).not.toBeInTheDocument();
        await waitFor(() =>
            expect(requests.at(-1)?.path).not.toBe("/api/messages"),
        );
        expect(
            requests.some(
                (request) =>
                    request.path === "/api/messages" &&
                    JSON.stringify(request.body) ===
                        JSON.stringify({ ids: ["x-1"], folder: "inbox" }),
            ),
        ).toBe(true);
    });

    it.each([
        ["l", "Saved for later"],
        ["#", "Moved to Trash"],
    ])("moves the conversation with %s", async (key, text) => {
        server();
        await opened();

        press(key);

        expect(await screen.findByRole("status")).toHaveTextContent(text);
    });

    it.each([
        ["Archive", "Archived"],
        ["Read later", "Saved for later"],
        ["Delete", "Moved to Trash"],
    ])("moves the conversation with %s in the toolbar", async (name, text) => {
        server();
        await opened();

        fireEvent.click(
            within(screen.getByRole("toolbar")).getByRole("button", { name }),
        );

        expect(await screen.findByRole("status")).toHaveTextContent(text);
    });

    it("stars with S and from the toolbar, and marks as unread", async () => {
        const requests = server();
        await opened();
        const toolbar = () => within(screen.getByRole("toolbar"));

        press("s");
        await waitFor(() =>
            expect(
                toolbar().getByRole("button", { name: "Star" }),
            ).toHaveAttribute("aria-pressed", "true"),
        );
        fireEvent.click(toolbar().getByRole("button", { name: "Star" }));
        fireEvent.click(
            toolbar().getByRole("button", { name: "Mark as unread" }),
        );

        await waitFor(() =>
            expect(
                toolbar().getByRole("button", { name: "Mark as read" }),
            ).toBeInTheDocument(),
        );
        expect(
            requests.some(
                (request) =>
                    JSON.stringify(request.body) ===
                    JSON.stringify({ threads: ["menu"], starred: true }),
            ),
        ).toBe(true);
    });

    it("opens the compose window with Compose and C, and minimises it with Esc", async () => {
        server();
        await opened();

        fireEvent.click(screen.getByRole("button", { name: "Compose" }));

        const body = screen.getByRole("textbox", { name: "Message" });
        fireEvent.change(body, { target: { value: "Fish." } });
        fireEvent.keyDown(body, { key: "Escape" });

        expect(screen.queryByRole("textbox", { name: "Message" })).toBeNull();
        expect(
            screen.getByRole("region", { name: "New message" }),
        ).toBeInTheDocument();

        press("c");

        expect(screen.getByRole("textbox", { name: "Message" })).toHaveValue(
            "Fish.",
        );
        expect(subject()).toBe(VIEWS.menu);
    });

    it("brings the maximised window back with Esc, then minimises it once nothing else is open", async () => {
        server();
        await opened();

        press("c");
        fireEvent.click(screen.getByRole("button", { name: "Make bigger" }));
        expect(
            screen.getByRole("button", { name: "Make smaller" }),
        ).toBeInTheDocument();

        fireEvent.keyDown(document, { key: "Escape" });
        expect(
            screen.getByRole("button", { name: "Make bigger" }),
        ).toBeInTheDocument();

        press("Escape");
        expect(screen.queryByRole("textbox", { name: "Message" })).toBeNull();
    });

    it("sends from the compose window, telling it with Undo", async () => {
        const requests = server();
        await opened();

        press("c");
        fireEvent.change(screen.getByRole("combobox", { name: "To" }), {
            target: { value: "ravi@example.com" },
        });
        fireEvent.keyDown(screen.getByRole("textbox", { name: "Message" }), {
            key: "Enter",
            ctrlKey: true,
        });

        expect(await screen.findByRole("status")).toHaveTextContent(
            "Sent to ravi@example.com",
        );
        expect(
            screen.getByRole("button", { name: "Undo" }),
        ).toBeInTheDocument();
        expect(
            screen.queryByRole("region", { name: "New message" }),
        ).toBeNull();
        expect(
            requests.filter((request) => request.path === "/api/send"),
        ).toHaveLength(1);
    });

    it("discards a draft from the compose window, bringing it back with Undo", async () => {
        server();
        await opened();

        press("c");
        fireEvent.change(screen.getByRole("textbox", { name: "Message" }), {
            target: { value: "Fish." },
        });
        fireEvent.click(screen.getByRole("button", { name: "Discard" }));

        expect(
            screen.queryByRole("region", { name: "New message" }),
        ).toBeNull();
        fireEvent.click(await screen.findByRole("button", { name: "Undo" }));
        expect(screen.getByRole("textbox", { name: "Message" })).toHaveValue(
            "Fish.",
        );
    });

    it("pops a reply out into the compose window", async () => {
        server();
        await opened();

        press("r");
        fireEvent.change(screen.getByRole("textbox", { name: "Reply" }), {
            target: { value: "Fish." },
        });
        fireEvent.click(
            screen.getByRole("button", { name: "Open in the compose window" }),
        );

        expect(screen.queryByRole("textbox", { name: "Reply" })).toBeNull();
        expect(screen.getByRole("textbox", { name: "Message" })).toHaveValue(
            "Fish.",
        );
    });

    it("shakes the address of a draft sent without one, and sends nothing", async () => {
        const made = flights();
        const requests = server();
        await opened();

        press("c");
        fireEvent.click(screen.getByRole("button", { name: "Send" }));

        expect(screen.getByRole("combobox", { name: "To" })).toHaveAttribute(
            "aria-invalid",
            "true",
        );
        expect(made).toHaveLength(0);
        expect(
            requests.filter((request) => request.path === "/api/send"),
        ).toEqual([]);
    });

    it("sends with the balloon, which lands once it is gone, and comes back on Undo", async () => {
        const made = flights();
        server({ "POST /api/send/sent-1/undo": () => [200, {}] });
        await opened();
        const send = () => {
            press("c");
            fireEvent.change(screen.getByRole("combobox", { name: "To" }), {
                target: { value: "ravi@example.com" },
            });
            fireEvent.click(screen.getByRole("button", { name: "Send" }));
        };

        send();
        expect(made).toHaveLength(1);
        expect(made[0].options.duration).toBe(FLIGHT_TIME);
        expect(made[0].animation.cancel).not.toHaveBeenCalled();

        // Land it once gone, and let it go
        act(() => made[0].animation.onfinish?.());
        expect(made[0].animation.cancel).toHaveBeenCalledOnce();

        send();
        expect(made).toHaveLength(2);
        fireEvent.click(await screen.findByRole("button", { name: "Undo" }));

        await waitFor(() =>
            expect(made[1].animation.cancel).toHaveBeenCalledOnce(),
        );
        expect(screen.getByRole("combobox", { name: "To" })).toHaveValue(
            "ravi@example.com",
        );
    });

    it("answers in place with Reply, and folds the reply with Esc", async () => {
        server();
        await opened();

        fireEvent.click(screen.getByRole("button", { name: "Reply" }));

        const body = screen.getByRole("textbox", { name: "Reply" });
        expect(body).toHaveFocus();
        fireEvent.change(body, { target: { value: "Fish." } });
        fireEvent.keyDown(body, { key: "Escape" });

        expect(screen.queryByRole("textbox", { name: "Reply" })).toBeNull();
        expect(
            screen.getByRole("button", {
                name: /Your reply to Tomás Reis, not sent yet/,
            }),
        ).toBeInTheDocument();
        expect(subject()).toBe(VIEWS.menu);

        fireEvent.click(screen.getByRole("button", { name: "Forward" }));

        expect(
            screen.getByRole("button", { name: "Forward", pressed: true }),
        ).toBeInTheDocument();
        expect(screen.getByRole("textbox", { name: "Forward" })).toHaveValue(
            "Fish.",
        );
    });

    it("shows a row pressed in Split after an email was opened in List", async () => {
        window.localStorage.setItem(VIEW_KEY, "list");
        server();
        renderPage();
        await screen.findByRole("button", { name: /^Open Menu/ });
        press("Enter");
        await waitFor(() => expect(subject()).toBe("Menu for Saturday"));

        press("2");
        fireEvent.click(
            screen.getByRole("button", { name: /^Open Can you look/ }),
        );

        await waitFor(() =>
            expect(subject()).toBe("Can you look at the contract before noon?"),
        );
    });

    it("shows every address a reply goes to, and warns, when it isn't the sender's", async () => {
        const requests = server({
            "GET /api/conversations/menu": () => [
                200,
                {
                    thread: "menu",
                    messages: [
                        message({
                            id: "menu-1",
                            thread: "menu",
                            subject: "Menu for Saturday",
                            from: {
                                name: "Ana Costa",
                                address: "ana@corp.example",
                            },
                            reply_to: [
                                {
                                    name: "Ana Costa",
                                    address: "ana@evil.example",
                                },
                                { name: "", address: "copy@evil.example" },
                            ],
                        }),
                    ],
                    earlier: 0,
                },
            ],
        });
        await opened();
        const everyone = "Ana Costa <ana@evil.example> and copy@evil.example";
        expect(screen.getByText(`Reply to ${everyone}`)).toBeInTheDocument();

        press("r");

        expect(screen.getByText(`To ${everyone}`)).toBeInTheDocument();
        expect(screen.getByRole("note")).toHaveTextContent(
            "Replies go to another address than the sender's, ana@corp.example.",
        );
        fireEvent.change(screen.getByRole("textbox", { name: "Reply" }), {
            target: { value: "Paid." },
        });
        fireEvent.click(screen.getByRole("button", { name: "Send" }));
        await waitFor(() =>
            expect(
                requests.find((request) => request.path === "/api/send")?.body,
            ).toMatchObject({
                to: ["Ana Costa <ana@evil.example>", "copy@evil.example"],
            }),
        );
    });

    it("names everyone a reply to one's own email goes to, and still them once another email comes", async () => {
        vi.stubGlobal("EventSource", FakeEventSource);
        FakeEventSource.sources = [];
        const own = message({
            id: "menu-1",
            thread: "menu",
            subject: "Menu for Saturday",
            from: { name: NORA.name, address: NORA.address },
            to: [
                { name: "Bo", address: "bo@b.example" },
                { name: "Cy", address: "cy@b.example" },
            ],
        });
        let messages = [own];
        server({
            "GET /api/conversations/menu": () => [
                200,
                { thread: "menu", messages, earlier: 0 },
            ],
        });
        await opened();

        press("r");
        expect(screen.getByText("To Bo and Cy")).toBeInTheDocument();
        expect(screen.queryByRole("note")).toBeNull();

        messages = [own, message({ id: "menu-2", thread: "menu" })];
        act(() => FakeEventSource.sources[0].emit("mail"));
        await screen.findByText(/See you at eight!/);

        expect(screen.getByText("To Bo and Cy")).toBeInTheDocument();
    });

    it("answers with R, A and F, and shows a reply sent at once", async () => {
        server();
        await opened();

        press("f");
        expect(
            screen.getByRole("button", { name: "Forward", pressed: true }),
        ).toBeInTheDocument();

        press("Escape");
        press("a");
        expect(
            screen.getByRole("button", { name: "Reply", pressed: true }),
        ).toBeInTheDocument();

        press("Escape");
        press("r");
        const body = screen.getByRole("textbox", { name: "Reply" });
        fireEvent.change(body, { target: { value: "Fish for all." } });
        fireEvent.keyDown(body, { key: "Enter", metaKey: true });

        expect(screen.getByText("Just now")).toBeInTheDocument();
        expect(screen.getByText("Fish for all.")).toBeInTheDocument();
    });

    it("answers an email of the user's own to the people it went to", async () => {
        server({
            "GET /api/conversations/menu": () => [
                200,
                {
                    thread: "menu",
                    messages: [
                        message({
                            id: "menu-1",
                            thread: "menu",
                            from: { name: "Nora Vale", address: NORA.address },
                            to: [
                                {
                                    name: "Tomás Reis",
                                    address: "tomas@northpier.example",
                                },
                            ],
                        }),
                    ],
                },
            ],
        });
        await opened();

        expect(
            screen.getByRole("button", { name: /^Reply to Tomás Reis/ }),
        ).toBeInTheDocument();
    });

    it("opens the chosen conversation to answer it, in List", async () => {
        window.localStorage.setItem(VIEW_KEY, "list");
        server();
        renderPage();
        await screen.findByText(VIEWS.contract);

        press("r");

        expect(
            await screen.findByRole("textbox", { name: "Reply" }),
        ).toBeInTheDocument();
        expect(subject()).toBe(VIEWS.menu);
    });

    it("does nothing with R before a conversation is chosen", async () => {
        window.localStorage.setItem(VIEW_KEY, "list");
        server({}, []);
        renderPage();
        await screen.findByRole("heading", { name: "All clear" });

        press("r");

        expect(screen.queryByRole("textbox", { name: "Reply" })).toBeNull();
    });

    it("suggests the people of the mailbox in the address fields", async () => {
        server({}, [
            ...INBOX,
            conversation(
                "receipt",
                {},
                {
                    from: { name: "Shop", address: "shop@example.com" },
                    automatic: true,
                },
            ),
        ]);
        await opened();

        const people = [
            ...document.querySelectorAll<HTMLOptionElement>("#people option"),
        ].map((option) => option.value);

        expect(people).toEqual([
            "Tomás Reis <tomas@northpier.example>",
            "Lena Okafor <lena@okafor-legal.example>",
            "Build server <builds@ci.example>",
        ]);
    });

    it("edits and sends again an email that wasn't delivered", async () => {
        server({
            "GET /api/conversations/menu": () => [
                200,
                {
                    thread: "menu",
                    messages: [
                        message({
                            id: "menu-1",
                            from: { name: "Nora Vale", address: NORA.address },
                            to: [
                                {
                                    name: "Tomás Reis",
                                    address: "tomas@northpier.example",
                                },
                            ],
                            cc: [{ name: "", address: "ravi@example.com" }],
                            subject: "Menu for Saturday",
                            text: "Fish for all.",
                            deliveries: [
                                {
                                    recipient: "tomas@northpier.example",
                                    state: "failed",
                                    reason: "No such user",
                                    next_try: 0,
                                    give_up: 0,
                                    host: "",
                                    encrypted: false,
                                },
                            ],
                        }),
                    ],
                },
            ],
        });
        await opened();

        fireEvent.click(
            screen.getByRole("button", { name: "Edit and send again" }),
        );

        expect(screen.getByRole("combobox", { name: "To" })).toHaveValue(
            "Tomás Reis <tomas@northpier.example>",
        );
        expect(screen.getByRole("combobox", { name: "Cc" })).toHaveValue(
            "ravi@example.com",
        );
        expect(screen.getByRole("textbox", { name: "Subject" })).toHaveValue(
            "Menu for Saturday",
        );
        expect(screen.getByRole("textbox", { name: "Message" })).toHaveValue(
            "Fish for all.",
        );
    });

    it("shows the raw message with V, and closes it with Esc", async () => {
        server();
        await opened();

        press("v");

        const dialog = await screen.findByRole("dialog", {
            name: "Raw message",
        });
        await waitFor(() =>
            expect(dialog.querySelector("pre")).toHaveTextContent("Perfect."),
        );

        press("Escape");

        expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });

    it("closes the raw message with its button, and when it can't be read", async () => {
        server({
            "GET /api/messages/contract-1/raw": () => [500, "failed"],
        });
        await opened();

        press("v");
        fireEvent.click(await screen.findByRole("button", { name: "Close" }));
        expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

        press("j");
        await waitFor(() => expect(subject()).toBe(VIEWS.contract));
        press("v");

        await waitFor(() =>
            expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
        );
    });

    it("drops a raw message that comes after it was closed", async () => {
        let answer: (value: [number, unknown]) => void = () => {};
        server({
            "GET /api/messages/menu-1/raw": () =>
                new Promise((resolve) => (answer = resolve)),
        });
        await opened();

        press("v");
        await screen.findByRole("dialog", { name: "Raw message" });
        press("Escape");
        await act(async () => answer([200, "Subject: Late\r\n\r\nToo late."]));

        expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });

    it("names the raw message of an email without a subject", async () => {
        server({
            "GET /api/conversations/menu": () => [
                200,
                {
                    thread: "menu",
                    messages: [
                        message({ id: "menu-1", thread: "menu", subject: "" }),
                    ],
                },
            ],
        });
        renderPage();
        await waitFor(() => expect(subject()).toBe("(no subject)"));

        press("v");

        const dialog = await screen.findByRole("dialog", {
            name: "Raw message",
        });
        expect(
            within(dialog).getByRole("heading", { name: "(no subject)" }),
        ).toBeInTheDocument();
    });

    it("leaves the conversation behind the raw message and the picture to every key but Esc", async () => {
        const requests = server({
            "GET /api/messages/contract-1/raw": () => [200, "Subject: Hi"],
        });
        await opened();
        press("j");
        await waitFor(() => expect(subject()).toBe(VIEWS.contract));
        const changes = () =>
            requests.filter((request) => request.method === "PATCH").length;
        const before = changes();

        press("v");
        const dialog = await screen.findByRole("dialog", {
            name: "Raw message",
        });
        await waitFor(() =>
            expect(dialog.querySelector("pre")).toHaveTextContent("Subject"),
        );
        for (const key of ["#", "e", "l", "s", "j", "k"]) press(key);

        expect(changes()).toBe(before);
        expect(subject()).toBe(VIEWS.contract);
        press("Escape");
        expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

        fireEvent.click(screen.getByRole("button", { name: "fish.png" }));
        for (const key of ["#", "e", "s", "k"]) press(key);

        expect(changes()).toBe(before);
        expect(subject()).toBe(VIEWS.contract);
        press("Escape");
        expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

        fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
        press("e");
        press("j");

        expect(changes()).toBe(before);
        expect(subject()).toBe(VIEWS.contract);
    });

    it("does nothing with V before a conversation shows", async () => {
        server({ "GET /api/conversations/menu": () => new Promise(() => {}) });
        renderPage();
        await screen.findByText("1 of 3");

        press("v");

        expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });

    it("shows the delivery details, and the raw message from them", async () => {
        server();
        await opened();

        fireEvent.click(
            screen.getByRole("button", { name: "Verified sender" }),
        );
        fireEvent.click(
            await screen.findByRole("button", { name: "View raw message" }),
        );

        expect(
            await screen.findByRole("dialog", { name: "Raw message" }),
        ).toBeInTheDocument();
    });

    it("shows a picture large, and closes it with Esc and with its button", async () => {
        server();
        await opened();
        press("j");
        await waitFor(() => expect(subject()).toBe(VIEWS.contract));

        fireEvent.click(screen.getByRole("button", { name: "fish.png" }));
        expect(
            screen.getByRole("dialog", { name: "Picture fish.png" }),
        ).toBeInTheDocument();
        press("Escape");
        expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

        fireEvent.click(screen.getByRole("button", { name: "fish.png" }));
        fireEvent.click(screen.getByRole("button", { name: "Close" }));
        expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });

    it("switches the view with 1, 2 and 3", async () => {
        server();
        await opened();
        const app = () => document.querySelector("[data-view]");

        press("1");
        expect(app()).toHaveAttribute("data-view", "list");
        press("3");
        expect(app()).toHaveAttribute("data-view", "focus");
        press("2");
        expect(app()).toHaveAttribute("data-view", "split");
        press("2");
        expect(app()).toHaveAttribute("data-view", "split");
    });

    it("moves the screen to each change in a transition, drawn after it starts", async () => {
        window.localStorage.setItem(VIEW_KEY, "list");
        const moves = transitions();
        server();
        renderPage();
        await screen.findByText(VIEWS.contract);

        press("Enter");
        expect(subject()).toBe("");
        await waitFor(() => expect(subject()).toBe(VIEWS.menu));

        press("j");
        await waitFor(() => expect(subject()).toBe(VIEWS.contract));
        press("Escape");
        await waitFor(() => expect(subject()).toBe(""));
        press("2");
        await waitFor(() =>
            expect(document.querySelector("[data-view]")).toHaveAttribute(
                "data-view",
                "split",
            ),
        );
        press("c");
        expect(
            await screen.findByRole("region", { name: "New message" }),
        ).toBeInTheDocument();

        expect(moves).toEqual(["open", "next", "open", "view", "comp"]);
    });

    it("moves the highlight alone in the list, with nothing open", async () => {
        window.localStorage.setItem(VIEW_KEY, "list");
        const moves = transitions();
        server();
        renderPage();
        await screen.findByText(VIEWS.contract);

        press("j");

        expect(
            screen.getByRole("button", { name: /^Open Can you look/ }),
        ).toHaveAttribute("aria-current", "true");
        expect(moves).toEqual([]);
    });

    it("opens a conversation over the list in List, and goes back with Esc", async () => {
        window.localStorage.setItem(VIEW_KEY, "list");
        server();
        renderPage();
        await screen.findByText(VIEWS.contract);

        press("Enter");
        await waitFor(() => expect(subject()).toBe(VIEWS.menu));
        expect(
            screen.getByRole("button", { name: "Back to the list" }),
        ).toBeInTheDocument();

        press("Escape");
        await waitFor(() => expect(subject()).toBe(""));

        fireEvent.click(
            screen.getByRole("button", { name: /^Open Can you look/ }),
        );
        await waitFor(() => expect(subject()).toBe(VIEWS.contract));
        fireEvent.click(
            screen.getByRole("button", { name: "Back to the list" }),
        );

        await waitFor(() => expect(subject()).toBe(""));
    });

    it("acts on a row from the list in List", async () => {
        window.localStorage.setItem(VIEW_KEY, "list");
        const requests = server();
        renderPage();
        await screen.findByText(VIEWS.build);
        const row = screen.getByRole("button", {
            name: /^Open mailsis-smtp/,
        }).parentElement!;

        fireEvent.click(within(row).getByRole("button", { name: "Star" }));
        fireEvent.click(
            within(row).getByRole("button", { name: "Mark as unread" }),
        );
        fireEvent.click(
            within(row).getByRole("button", { name: "Read later" }),
        );

        expect(await screen.findByRole("status")).toHaveTextContent(
            "Saved for later",
        );
        expect(
            requests.filter((request) => request.method === "PATCH"),
        ).toHaveLength(3);

        fireEvent.click(
            within(
                screen.getByRole("button", { name: /^Open Can you look/ })
                    .parentElement!,
            ).getByRole("button", { name: "Archive" }),
        );

        await waitFor(() =>
            expect(screen.getByRole("status")).toHaveTextContent("Archived"),
        );
    });

    it("hides and shows the sidebar with B and with its button", async () => {
        server();
        await opened();

        press("b");
        expect(
            screen.queryByRole("navigation", { name: "Folders" }),
        ).not.toBeInTheDocument();

        fireEvent.click(
            screen.getByRole("button", { name: "Show the sidebar" }),
        );
        expect(
            screen.getByRole("navigation", { name: "Folders" }),
        ).toBeInTheDocument();
    });

    it("goes to a folder and to a type from the sidebar", async () => {
        const requests = server();
        await opened();

        const sidebar = within(
            screen.getByRole("navigation", { name: "Folders" }),
        );
        fireEvent.click(sidebar.getByRole("button", { name: "Archive" }));
        await waitFor(() => expect(document.title).toBe("Archive · Mailsis"));
        fireEvent.click(sidebar.getByRole("button", { name: "Alerts" }));

        await waitFor(() =>
            expect(requests.map((request) => request.path)).toContain(
                "/api/conversations?folder=inbox&kind=alerts&offset=0&limit=100",
            ),
        );
        expect(requests.map((request) => request.path)).toContain(
            "/api/conversations?folder=archive&offset=0&limit=100",
        );
    });

    it("switches the theme and signs out from the sidebar", async () => {
        server();
        await opened();

        fireEvent.click(screen.getByRole("button", { name: "Dark theme" }));
        expect(document.documentElement).toHaveClass("dark");

        fireEvent.click(screen.getByRole("button", { name: "Sign out" }));

        expect(await screen.findByText("signedOut")).toBeInTheDocument();
    });

    it("opens the command box with Ctrl or Cmd and K, even while typing, and closes it with Esc", async () => {
        server();
        await opened();
        const dialog = () =>
            screen.queryByRole("dialog", { name: "Search and commands" });

        fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
        expect(dialog()).toBeInTheDocument();
        fireEvent.keyDown(
            screen.getByRole("combobox", { name: "Search and commands" }),
            { key: "Escape" },
        );
        expect(dialog()).toBeNull();

        fireEvent.keyDown(screen.getByRole("searchbox"), {
            key: "k",
            metaKey: true,
        });
        expect(dialog()).toBeInTheDocument();
        press("Escape");
        expect(dialog()).toBeNull();
    });

    it.each([
        [
            "View as focus",
            () =>
                expect(document.querySelector("[data-view]")).toHaveAttribute(
                    "data-view",
                    "focus",
                ),
        ],
        [
            "Show or hide the sidebar",
            () =>
                expect(
                    screen.queryByRole("navigation", { name: "Folders" }),
                ).toBeNull(),
        ],
        [
            "Compose a new message",
            () =>
                expect(
                    screen.getByRole("region", { name: "New message" }),
                ).toBeInTheDocument(),
        ],
        [
            "Forward",
            () =>
                expect(
                    screen.getByRole("textbox", { name: "Forward" }),
                ).toBeInTheDocument(),
        ],
        [
            "View raw message",
            () =>
                expect(
                    screen.getByRole("dialog", { name: "Raw message" }),
                ).toBeInTheDocument(),
        ],
        [
            "Switch between light and dark",
            () => expect(document.documentElement).toHaveClass("dark"),
        ],
    ])("does %s from the command box", async (label, check) => {
        server();
        await opened();

        fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
        const field = screen.getByRole("combobox", {
            name: "Search and commands",
        });
        fireEvent.change(field, { target: { value: label } });
        fireEvent.keyDown(field, { key: "Enter" });

        expect(
            screen.queryByRole("dialog", { name: "Search and commands" }),
        ).toBeNull();
        check();
    });

    it.each([
        ["Archive", "archive"],
        ["Read later", "later"],
    ])(
        "moves the conversation with %s from the command box",
        async (label, folder) => {
            const requests = server();
            await opened();

            fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
            const field = screen.getByRole("combobox", {
                name: "Search and commands",
            });
            fireEvent.change(field, { target: { value: label } });
            fireEvent.keyDown(field, { key: "Enter" });

            await waitFor(() =>
                expect(
                    requests.find((request) => request.method === "PATCH")
                        ?.body,
                ).toMatchObject({ folder }),
            );
        },
    );

    it("stars, answers and goes to a folder from the command box, and signs out", async () => {
        server();
        await opened();
        const run = (label: string) => {
            fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
            const field = screen.getByRole("combobox", {
                name: "Search and commands",
            });
            fireEvent.change(field, { target: { value: label } });
            fireEvent.keyDown(field, { key: "Enter" });
        };

        run("Star");
        await waitFor(() =>
            expect(
                within(screen.getByRole("toolbar")).getByRole("button", {
                    name: "Star",
                }),
            ).toHaveAttribute("aria-pressed", "true"),
        );

        run("Reply all");
        expect(
            screen.getByRole("textbox", { name: "Reply" }),
        ).toBeInTheDocument();
        press("Escape");
        run("Reply");
        expect(
            screen.getByRole("textbox", { name: "Reply" }),
        ).toBeInTheDocument();

        run("View as list");
        expect(document.querySelector("[data-view]")).toHaveAttribute(
            "data-view",
            "list",
        );
        run("View as split");
        expect(document.querySelector("[data-view]")).toHaveAttribute(
            "data-view",
            "split",
        );

        run("Go to Archive");
        await waitFor(() => expect(document.title).toBe("Archive · Mailsis"));

        run("Sign out");
        expect(await screen.findByText("signedOut")).toBeInTheDocument();
    });

    it("finds emails from the command box, opening one, or showing every one", async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        const requests = server({
            "GET /api/conversations": (_, url) =>
                url.searchParams.get("q") === "lisbon"
                    ? [
                          200,
                          page([
                              conversation(
                                  "contract",
                                  {},
                                  { subject: VIEWS.contract },
                              ),
                          ]),
                      ]
                    : [200, page(INBOX)],
        });
        await opened();
        const search = (text: string) => {
            fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
            fireEvent.change(
                screen.getByRole("combobox", { name: "Search and commands" }),
                { target: { value: text } },
            );
            act(() => vi.advanceTimersByTime(SEARCH_REST));
        };

        search("lisbon");
        fireEvent.click(
            await screen.findByRole("option", { name: /Can you look/ }),
        );
        await waitFor(() => expect(subject()).toBe(VIEWS.contract));

        search("lisbon");
        fireEvent.click(
            await screen.findByRole("option", { name: /Show every email/ }),
        );
        await waitFor(() =>
            expect(
                requests.some((request) =>
                    request.path.startsWith(
                        "/api/conversations?q=lisbon&offset=0&limit=100",
                    ),
                ),
            ).toBe(true),
        );
        expect(
            requests.filter((request) => request.path.includes("limit=4")),
        ).toHaveLength(2);
    });

    it("tells the flags of a conversation found away from the list by its emails", async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        server({
            "GET /api/conversations": (_, url) =>
                url.searchParams.get("q") === "faraway"
                    ? [
                          200,
                          page([
                              conversation("far", {}, { subject: "Far away" }),
                          ]),
                      ]
                    : [200, page(INBOX)],
            "GET /api/conversations/far": () => [
                200,
                {
                    thread: "far",
                    messages: [
                        message({
                            id: "far-1",
                            thread: "far",
                            subject: "Far away",
                            seen: true,
                            starred: true,
                        }),
                    ],
                    earlier: 0,
                },
            ],
        });
        await opened();

        fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
        fireEvent.change(
            screen.getByRole("combobox", { name: "Search and commands" }),
            { target: { value: "faraway" } },
        );
        act(() => vi.advanceTimersByTime(SEARCH_REST));
        fireEvent.click(
            await screen.findByRole("option", { name: /Far away/ }),
        );
        await waitFor(() => expect(subject()).toBe("Far away"));

        expect(
            screen.getByRole("button", { name: "Star", pressed: true }),
        ).toBeInTheDocument();
        expect(
            screen.getByRole("button", { name: "Mark as unread" }),
        ).toBeInTheDocument();
    });

    it("brings the older emails of a long conversation when asked", async () => {
        const requests = server({
            "GET /api/conversations/menu": (_, url) => [
                200,
                url.searchParams.has("before")
                    ? {
                          thread: "menu",
                          messages: [
                              message({
                                  id: "menu-0",
                                  thread: "menu",
                                  text: "The first of them.",
                              }),
                          ],
                          earlier: 0,
                      }
                    : {
                          thread: "menu",
                          messages: [
                              message({
                                  id: "menu-1",
                                  thread: "menu",
                                  subject: "Menu for Saturday",
                              }),
                          ],
                          earlier: 1,
                      },
            ],
        });
        await opened();

        fireEvent.click(
            screen.getByRole("button", { name: "1 earlier email" }),
        );

        await screen.findByText("The first of them.");
        expect(
            requests.some(
                (request) =>
                    request.path === "/api/conversations/menu?before=menu-1",
            ),
        ).toBe(true);
        expect(screen.queryByRole("button", { name: /earlier/ })).toBeNull();
    });

    it("finds no emails with a single letter, nor keeps those of a search that failed", async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        const requests = server({
            "GET /api/conversations": (_, url) =>
                url.searchParams.get("q")
                    ? [500, { error: "internal" }]
                    : [200, page(INBOX)],
        });
        await opened();
        fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
        const field = screen.getByRole("combobox", {
            name: "Search and commands",
        });

        fireEvent.change(field, { target: { value: "m" } });
        act(() => vi.advanceTimersByTime(SEARCH_REST));
        fireEvent.change(field, { target: { value: "menu" } });
        act(() => vi.advanceTimersByTime(SEARCH_REST));

        await waitFor(() =>
            expect(
                requests.filter((request) => request.path.includes("limit=4")),
            ).toHaveLength(1),
        );
        expect(screen.queryByRole("option", { name: /Show every/ })).toBeNull();
    });

    it("without the sidebar, opens the command box from Search and with /, and composes", async () => {
        server();
        await opened();
        press("b");

        fireEvent.click(
            screen.getByRole("button", { name: "Search and commands" }),
        );
        expect(
            screen.getByRole("dialog", { name: "Search and commands" }),
        ).toBeInTheDocument();
        press("Escape");

        press("/");
        expect(
            screen.getByRole("dialog", { name: "Search and commands" }),
        ).toBeInTheDocument();
        press("Escape");

        fireEvent.click(screen.getByRole("button", { name: "Compose" }));
        expect(
            screen.getByRole("region", { name: "New message" }),
        ).toBeInTheDocument();
    });

    it("without the sidebar, goes to a folder from the balloon and to a type from the tabs", async () => {
        const requests = server();
        await opened();
        press("b");

        fireEvent.click(
            screen.getByRole("button", { name: "Folders, now in Inbox" }),
        );
        fireEvent.click(screen.getByRole("button", { name: "Sent" }));
        await waitFor(() => expect(document.title).toBe("Sent · Mailsis"));

        fireEvent.click(
            screen.getByRole("button", { name: "Folders, now in Sent" }),
        );
        fireEvent.click(screen.getByRole("button", { name: /^Inbox/ }));
        fireEvent.click(await screen.findByRole("button", { name: "Alerts" }));
        await waitFor(() =>
            expect(
                requests.some((request) =>
                    request.path.includes("kind=alerts"),
                ),
            ).toBe(true),
        );
    });

    it("tells the keys along the bottom in Focus, choosing and reading", async () => {
        server();
        await opened();

        press("3");
        expect(screen.getByLabelText("Keys")).toHaveTextContent("Enteropen");

        press("Enter");
        await waitFor(() =>
            expect(screen.getByLabelText("Keys")).toHaveTextContent("Esclist"),
        );

        press("1");
        expect(screen.queryByLabelText("Keys")).toBeNull();
    });

    it("goes to Split when the sidebar is turned on from Focus", async () => {
        server();
        await opened();

        press("3");
        press("b");

        expect(document.querySelector("[data-view]")).toHaveAttribute(
            "data-view",
            "split",
        );
        expect(
            screen.getByRole("navigation", { name: "Folders" }),
        ).toBeInTheDocument();
    });

    it("opens the card of a person after pointing at their name a moment, and closes it once the pointer leaves", async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        const requests = server({
            "GET /api/people/tomas%40northpier.example": () => [
                200,
                {
                    address: "tomas@northpier.example",
                    from_them: 3,
                    from_you: 1,
                    files: 0,
                    automatic: false,
                    sent: null,
                    conversations: [],
                },
            ],
        });
        await opened();
        const name = screen.getByRole("button", { name: "Tomás Reis" });
        const card = () =>
            screen.queryByRole("dialog", { name: "About Tomás Reis" });

        fireEvent.pointerEnter(name, { pointerType: "mouse" });
        act(() => vi.advanceTimersByTime(CARD_OPEN - 1));
        expect(card()).toBeNull();
        act(() => vi.advanceTimersByTime(1));
        expect(card()).toBeInTheDocument();
        await waitFor(() =>
            expect(card()).toHaveTextContent("You write to each other"),
        );
        expect(
            requests.some(
                (request) =>
                    request.path ===
                    "/api/people/tomas%40northpier.example?thread=menu",
            ),
        ).toBe(true);

        // Move the pointer over to the card, which stays, and away from it
        fireEvent.pointerLeave(name);
        fireEvent.pointerEnter(card()!);
        act(() => vi.advanceTimersByTime(CARD_CLOSE));
        expect(card()).toBeInTheDocument();
        fireEvent.pointerLeave(card()!);
        act(() => vi.advanceTimersByTime(CARD_CLOSE));
        expect(card()).toBeNull();
    });

    it("opens the card at once on a press, and closes it with Esc and on scroll", async () => {
        server();
        await opened();
        const card = () =>
            screen.queryByRole("dialog", { name: "About Tomás Reis" });

        fireEvent.click(
            screen.getByRole("button", { name: "About Tomás Reis" }),
        );
        expect(card()).toBeInTheDocument();
        expect(card()).toHaveTextContent("tomas@northpier.example");
        press("Escape");
        expect(card()).toBeNull();
        expect(subject()).toBe(VIEWS.menu);

        fireEvent.click(screen.getByRole("button", { name: "Tomás Reis" }));
        fireEvent.scroll(document);
        expect(card()).toBeNull();
    });

    it("writes to the person of a card, shows all their emails, and opens another", async () => {
        const requests = server({
            "GET /api/people/tomas%40northpier.example": () => [
                200,
                {
                    address: "tomas@northpier.example",
                    from_them: 3,
                    from_you: 1,
                    files: 0,
                    automatic: false,
                    sent: null,
                    conversations: [
                        {
                            ...message({
                                id: "contract-1",
                                thread: "contract",
                            }),
                            subject: VIEWS.contract,
                        },
                    ],
                },
            ],
        });
        await opened();
        const open = async () => {
            fireEvent.click(
                screen.getByRole("button", { name: "About Tomás Reis" }),
            );
            return screen.findByRole("dialog", { name: "About Tomás Reis" });
        };

        await open();
        fireEvent.click(screen.getByRole("button", { name: "Write" }));
        expect(screen.getByRole("combobox", { name: "To" })).toHaveValue(
            "Tomás Reis <tomas@northpier.example>",
        );
        fireEvent.click(screen.getByRole("button", { name: "Discard" }));

        await open();
        fireEvent.click(
            await screen.findByRole("button", { name: /^Can you look/ }),
        );
        await waitFor(() => expect(subject()).toBe(VIEWS.contract));

        await open();
        fireEvent.click(screen.getByRole("button", { name: "See all emails" }));
        await waitFor(() =>
            expect(
                requests.some((request) =>
                    request.path.includes("q=tomas%40northpier.example"),
                ),
            ).toBe(true),
        );
    });

    it("tells the checks of the person's email, and keeps the card when nothing more comes", async () => {
        server({
            "GET /api/conversations/menu": () => [
                200,
                {
                    thread: "menu",
                    messages: [
                        message({
                            id: "menu-1",
                            thread: "menu",
                            checks: {
                                spf: "pass",
                                dkim: "fail",
                                dmarc: "fail",
                            },
                        }),
                    ],
                },
            ],
            "GET /api/people/tomas%40northpier.example": () => [500, {}],
        });
        renderPage();
        await waitFor(() => expect(subject()).toBe(VIEWS.menu));

        fireEvent.click(screen.getByRole("button", { name: "Tomás Reis" }));

        const card = screen.getByRole("dialog", { name: "About Tomás Reis" });
        expect(card).toHaveTextContent("tomas@northpier.example");
        expect(card).not.toHaveTextContent("Messages");
    });

    it("drops what comes for a card closed already", async () => {
        let answer: (value: [number, unknown]) => void = () => {};
        server({
            "GET /api/people/tomas%40northpier.example": () =>
                new Promise((resolve) => (answer = resolve)),
        });
        await opened();

        fireEvent.click(screen.getByRole("button", { name: "Tomás Reis" }));
        press("Escape");
        await act(async () =>
            answer([
                200,
                {
                    address: "tomas@northpier.example",
                    from_them: 1,
                    from_you: 0,
                    files: 0,
                    automatic: false,
                    sent: null,
                    conversations: [],
                },
            ]),
        );

        expect(screen.queryByRole("dialog", { name: /^About/ })).toBeNull();
    });

    it("searches as the user types, once the typing rests", async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        const requests = server();
        await opened();
        const searches = () =>
            requests
                .map((request) => request.path)
                .filter((path) => path.includes("q="));

        press("/");
        const field = screen.getByRole("searchbox");
        expect(field).toHaveFocus();
        fireEvent.change(field, { target: { value: "sea" } });
        fireEvent.change(field, { target: { value: "sea bass " } });
        act(() => vi.advanceTimersByTime(SEARCH_REST));

        await waitFor(() =>
            expect(searches()).toEqual([
                "/api/conversations?q=sea+bass&offset=0&limit=100",
            ]),
        );
        await waitFor(() => expect(document.title).toBe("sea bass · Mailsis"));
        expect(
            screen.queryByRole("button", { current: true, name: /Inbox/ }),
        ).not.toBeInTheDocument();
    });

    it("clears the search with Esc in its field, and with Esc anywhere", async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        server();
        await opened();
        const field = screen.getByRole("searchbox");

        fireEvent.change(field, { target: { value: "menu" } });
        act(() => vi.advanceTimersByTime(SEARCH_REST));
        await waitFor(() => expect(document.title).toBe("menu · Mailsis"));
        fireEvent.keyDown(field, { key: "Escape" });
        act(() => vi.advanceTimersByTime(SEARCH_REST));
        await waitFor(() => expect(document.title).toBe("Inbox · Mailsis"));

        fireEvent.change(field, { target: { value: "menu" } });
        act(() => vi.advanceTimersByTime(SEARCH_REST));
        await waitFor(() => expect(document.title).toBe("menu · Mailsis"));
        press("Escape");

        await waitFor(() => expect(document.title).toBe("Inbox · Mailsis"));
        expect(field).toHaveValue("");
    });

    it("says when a search finds nothing", async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        server();
        await opened();

        fireEvent.change(screen.getByRole("searchbox"), {
            target: { value: "nothing" },
        });
        act(() => vi.advanceTimersByTime(SEARCH_REST));

        await waitFor(() =>
            expect(screen.getAllByText("No results")).toHaveLength(2),
        );
        press("1");
        // Say so in the list, and in the open email hidden behind it too
        expect(
            (await screen.findAllByText('Nothing matches "nothing".'))[0],
        ).toBeVisible();
    });

    it("says when a folder is empty, with the balloon asleep", async () => {
        server({}, []);
        renderPage();

        expect(await screen.findByText("Nothing here")).toBeInTheDocument();
        expect(
            screen.getByRole("heading", { name: "All clear" }),
        ).toBeInTheDocument();
    });

    it("does nothing with Esc when there is nothing to close", async () => {
        server();
        await opened();

        press("Escape");

        expect(subject()).toBe(VIEWS.menu);
    });

    it("tells the time again every minute", async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        server();
        await opened();

        act(() => vi.advanceTimersByTime(60 * 1000));

        expect(subject()).toBe(VIEWS.menu);
    });

    it("lets go of its timers once it is gone", async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        server();
        const { unmount } = renderPage();
        await waitFor(() => expect(subject()).toBe(VIEWS.menu));
        fireEvent.change(screen.getByRole("searchbox"), {
            target: { value: "sea" },
        });

        unmount();

        expect(vi.getTimerCount()).toBe(0);
    });
});
