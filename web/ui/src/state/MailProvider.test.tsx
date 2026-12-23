import { act, render, screen, waitFor } from "@testing-library/react";
import { useLayoutEffect } from "react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Conversation } from "../api/types";
import { NORA, fakeApi } from "../test/api";
import type { Routes } from "../test/api";
import { FakeEventSource } from "../test/events";
import { NOW, conversation, message, page } from "../test/mail";
import { endTransitions, fakeTransitions } from "../test/motion";
import {
    EVENTS_LONGEST,
    EVENTS_RETRY,
    MailProvider,
    useMail,
} from "./MailProvider";
import { VIEW_KEY } from "./preferences";
import { PreferencesProvider } from "./PreferencesProvider";
import { SessionProvider, useSession } from "./SessionProvider";
import { ToastProvider, useToast } from "./ToastProvider";

const kept: {
    mail?: ReturnType<typeof useMail>;
    toast?: ReturnType<typeof useToast>;
} = {};

/**
 * Shows the mailbox, the session and the toast, and keeps the mailbox and
 * the toast for the test to act on.
 */
function Probe() {
    const mail = useMail();
    const session = useSession();
    const toasting = useToast();
    useLayoutEffect(() => {
        kept.mail = mail;
        kept.toast = toasting;
    });
    const { state } = mail;
    return (
        <>
            <output data-testid="status">{session.status}</output>
            <output data-testid="rows">
                {state.rows.map((row) => row?.thread ?? "_").join(",")}
            </output>
            <output data-testid="flags">
                {state.rows
                    .map(
                        (row) =>
                            `${row?.unread ? "u" : ""}${row?.starred ? "s" : ""}`,
                    )
                    .join(",")}
            </output>
            <output data-testid="chosen">
                {`${state.selected} ${state.open} ${mail.current}`}
            </output>
            <output data-testid="shown">
                {mail.conversation?.thread ?? ""}
            </output>
            <output data-testid="emails">
                {mail.conversation?.messages
                    .map(
                        (each) =>
                            `${each.id}${each.seen ? "" : "*"}${each.starred ? "+" : ""}`,
                    )
                    .join(",") ?? ""}
            </output>
            <output data-testid="info">{String(state.info)}</output>
            <output data-testid="fresh">{state.fresh.join(",")}</output>
            <output data-testid="counts">
                {String(state.counts.folders.inbox ?? 0)}
            </output>
            <output data-testid="toast">{toasting.toast?.text ?? ""}</output>
        </>
    );
}

const text = (id: string) => screen.getByTestId(id).textContent;

/**
 * The bodies of the changes to conversations that were sent.
 */
const patches = (requests: ReturnType<typeof server>) =>
    requests
        .filter(
            (request) =>
                request.method === "PATCH" &&
                request.path === "/api/conversations",
        )
        .map((request) => request.body as { threads: string[] });

/**
 * A server whose inbox holds a, b and c, all read, with routes that can be
 * replaced, and every change answered.
 */
const server = (routes: Routes = {}, rows: Conversation[] = []) => {
    const inbox = rows.length
        ? rows
        : ["a", "b", "c"].map((thread) => conversation(thread));
    return fakeApi({
        "GET /api/session": () => [200, NORA],
        "GET /api/counts": () => [200, { folders: { inbox: 2 }, kinds: {} }],
        "GET /api/conversations": () => [200, page(inbox)],
        "GET /api/conversations/a": () => [
            200,
            { thread: "a", messages: [message({ thread: "a" })] },
        ],
        "GET /api/conversations/b": () => [
            200,
            { thread: "b", messages: [message({ thread: "b" })] },
        ],
        "GET /api/conversations/c": () => [
            200,
            { thread: "c", messages: [message({ thread: "c" })] },
        ],
        "PATCH /api/conversations": () => [
            200,
            {
                ids: ["a-1", "a-2"],
                folders: { "a-1": "inbox", "a-2": "inbox" },
            },
        ],
        "PATCH /api/messages": () => [200, { changed: 2 }],
        "POST /api/conversations/delete": () => [200, { deleted: 1 }],
        ...routes,
    });
};

/**
 * Holds the mailbox back until the user is signed in, as the app does.
 */
function SignedIn({ children }: { children: ReactNode }) {
    const { status } = useSession();
    return status === "signedIn" ? (
        children
    ) : (
        <output data-testid="session">{status}</output>
    );
}

const renderProvider = () =>
    render(
        <SessionProvider>
            <SignedIn>
                <PreferencesProvider>
                    <ToastProvider>
                        <MailProvider>
                            <Probe />
                        </MailProvider>
                    </ToastProvider>
                </PreferencesProvider>
            </SignedIn>
        </SessionProvider>,
    );

/**
 * An inbox of many conversations, t0 the newest, listed a page at a time
 * from the rows a test changes, as the server would.
 */
const many = (count: number) => {
    const inbox = Array.from({ length: count }, (_, index) =>
        conversation(`t${index}`, {}, { date: NOW - index * 60 * 1000 }),
    );
    const list = (url: URL): [number, unknown] => {
        const offset = Number(url.searchParams.get("offset"));
        return [200, page(inbox.slice(offset, offset + 100), inbox.length)];
    };
    return {
        inbox,
        list,
        /**
         * Brings a new email in, as another client or a sender would.
         */
        arrive: (thread: string) =>
            inbox.unshift(conversation(thread, {}, { date: NOW + 1 })),
        /**
         * Takes a conversation out of the inbox.
         */
        leave: (thread: string) => {
            const index = inbox.findIndex((row) => row.thread === thread);
            if (index >= 0) inbox.splice(index, 1);
        },
    };
};

/**
 * How many times the list was asked for from a position.
 */
const askedFrom = (requests: ReturnType<typeof server>, offset: number) =>
    requests.filter((request) => request.path.includes(`offset=${offset}&`))
        .length;

/**
 * Renders the mailbox and waits for its first page.
 */
const ready = async () => {
    renderProvider();
    await waitFor(() => expect(text("rows")).toBe("a,b,c"));
};

afterEach(endTransitions);

describe("MailProvider", () => {
    it("asks for the first page and the counts of the inbox as it starts", async () => {
        const requests = server();
        await ready();

        expect(requests.map((request) => request.path)).toEqual(
            expect.arrayContaining([
                "/api/conversations?folder=inbox&offset=0&limit=100",
                "/api/counts",
            ]),
        );
        await waitFor(() => expect(text("counts")).toBe("2"));
        expect(text("chosen")).toBe("a null a");
    });

    it("shows the chosen conversation in Split, and reads its neighbours ahead", async () => {
        const requests = server();
        await ready();

        await waitFor(() => expect(text("shown")).toBe("a"));
        await waitFor(() =>
            expect(requests.map((request) => request.path)).toContain(
                "/api/conversations/b",
            ),
        );

        // Show what was read ahead at once, without asking again
        const asked = requests.length;
        act(() => kept.mail!.step(1));

        expect(text("shown")).toBe("b");
        await waitFor(() =>
            expect(requests.map((request) => request.path)).toContain(
                "/api/conversations/c",
            ),
        );
        expect(
            requests
                .slice(asked)
                .filter((request) => request.path === "/api/conversations/b"),
        ).toHaveLength(0);
    });

    it("reads the chosen conversation ahead in List, showing nothing until one opens", async () => {
        window.localStorage.setItem(VIEW_KEY, "list");
        const requests = server();
        await ready();

        expect(text("chosen")).toBe("a null null");
        await waitFor(() =>
            expect(
                requests
                    .map((request) => request.path)
                    .filter((path) => path.startsWith("/api/conversations/")),
            ).toEqual(["/api/conversations/a", "/api/conversations/b"]),
        );
        expect(text("shown")).toBe("");

        act(() => kept.mail!.open("b"));

        expect(text("chosen")).toBe("b b b");
        await waitFor(() => expect(text("shown")).toBe("b"));

        act(() => kept.mail!.open(null));

        expect(text("chosen")).toBe("b null null");
    });

    it("reads the conversations of the trash from the trash", async () => {
        const requests = server({
            "GET /api/conversations": (_, url) => [
                200,
                page(
                    url.searchParams.get("folder") === "trash"
                        ? [conversation("t")]
                        : [conversation("a")],
                ),
            ],
            "GET /api/conversations/t": () => [
                200,
                { thread: "t", messages: [message({ thread: "t" })] },
            ],
        });
        renderProvider();
        await waitFor(() => expect(text("rows")).toBe("a"));

        act(() => kept.mail!.go({ folder: "trash", query: "" }));

        await waitFor(() =>
            expect(requests.map((request) => request.path)).toContain(
                "/api/conversations/t?trash=true",
            ),
        );
    });

    it("reads again from the trash a conversation first read from another folder", async () => {
        const requests = server();
        await ready();
        await waitFor(() => expect(text("shown")).toBe("a"));

        act(() => kept.mail!.go({ folder: "trash", query: "" }));
        await waitFor(() => expect(text("rows")).toBe("a,b,c"));

        await waitFor(() =>
            expect(
                requests.some(
                    (request) =>
                        request.path === "/api/conversations/a?trash=true",
                ),
            ).toBe(true),
        );
    });

    it("doesn't ask for the first page again, nor reconnect to the events, when a toast shows", async () => {
        const requests = server();
        const sources = vi.fn();
        vi.stubGlobal(
            "EventSource",
            class extends FakeEventSource {
                constructor(url: string) {
                    super(url);
                    sources();
                }
            },
        );
        await ready();
        const pages = () =>
            requests.filter((request) =>
                request.path.startsWith("/api/conversations?"),
            ).length;
        const before = pages();

        act(() => kept.toast!.tell({ text: "Hello" }));
        await waitFor(() => expect(text("toast")).toBe("Hello"));

        expect(pages()).toBe(before);
        expect(sources).toHaveBeenCalledTimes(1);
    });

    it("marks the conversation that shows as read", async () => {
        const requests = server({}, [
            conversation("a", { unread: true }),
            conversation("b", { unread: true }),
        ]);
        renderProvider();

        await waitFor(() => expect(text("flags")).toBe(",u"));
        expect(
            requests.find((request) => request.method === "PATCH")?.body,
        ).toEqual({ threads: ["a"], seen: true });
    });

    it("goes to a folder, a type or a search", async () => {
        const requests = server();
        await ready();

        act(() =>
            kept.mail!.go({ folder: "inbox", kind: "alerts", query: "" }),
        );
        act(() => kept.mail!.go({ folder: "inbox", query: "sea bass" }));

        await waitFor(() =>
            expect(requests.map((request) => request.path)).toEqual(
                expect.arrayContaining([
                    "/api/conversations?folder=inbox&kind=alerts&offset=0&limit=100",
                    "/api/conversations?q=sea+bass&offset=0&limit=100",
                ]),
            ),
        );
    });

    it("tells when the first page can't be read", async () => {
        server({
            "GET /api/conversations": () => [500, { error: "internal" }],
        });
        renderProvider();

        await waitFor(() =>
            expect(text("toast")).toBe(
                "Mailsis can't be reached. Check your connection.",
            ),
        );
    });

    it("signs out when the session has ended", async () => {
        server({ "GET /api/counts": () => [401, { error: "unauthorized" }] });
        renderProvider();

        await waitFor(() => expect(text("session")).toBe("signedOut"));
    });

    it("asks for the rows that come into view once, a page at a time", async () => {
        const first = Array.from({ length: 100 }, (_, index) =>
            conversation(`t${index}`),
        );
        let fails = true;
        const requests = server({
            "GET /api/conversations": (_, url) => {
                const offset = Number(url.searchParams.get("offset"));
                if (offset === 200 && fails) {
                    fails = false;
                    return [500, { error: "internal" }];
                }
                return [
                    200,
                    page(
                        offset === 0 ? first : [conversation(`t${offset}`)],
                        250,
                    ),
                ];
            },
        });
        renderProvider();
        await waitFor(() => expect(text("rows")?.split(",")).toHaveLength(250));
        const pages = () =>
            requests
                .filter((request) =>
                    request.path.startsWith("/api/conversations?"),
                )
                .map((request) =>
                    new URLSearchParams(request.path.split("?")[1]).get(
                        "offset",
                    ),
                );

        // Ask for neither the first page, there already, nor anything past the list
        act(() => kept.mail!.need(0, 99));
        act(() => kept.mail!.need(240, 400));

        await waitFor(() => expect(pages()).toEqual(["0", "200"]));

        // Ask again for a page that failed, and not for one that came
        act(() => kept.mail!.need(240, 249));
        await waitFor(() => expect(pages()).toEqual(["0", "200", "200"]));
        await waitFor(() => expect(text("rows")).toContain("t200"));
        act(() => kept.mail!.need(240, 249));

        expect(pages()).toEqual(["0", "200", "200"]);
    });

    it("asks for a whole page that hasn't come, such as the second of 250 rows", async () => {
        const first = Array.from({ length: 100 }, (_, index) =>
            conversation(`t${index}`),
        );
        const requests = server({
            "GET /api/conversations": (_, url) => {
                const offset = Number(url.searchParams.get("offset"));
                return [
                    200,
                    page(
                        offset === 0 ? first : [conversation(`t${offset}`)],
                        250,
                    ),
                ];
            },
        });
        renderProvider();
        await waitFor(() => expect(text("rows")?.split(",")).toHaveLength(250));

        act(() => kept.mail!.need(150, 160));

        await waitFor(() =>
            expect(
                requests.some((request) =>
                    request.path.includes("offset=100&"),
                ),
            ).toBe(true),
        );
        await waitFor(() => expect(text("rows")).toContain("t100"));
    });

    it("asks again for the pages a push may have changed, or a move left a hole in", async () => {
        vi.stubGlobal("EventSource", FakeEventSource);
        FakeEventSource.sources = [];
        const requests = server({
            "GET /api/conversations": (_, url) => {
                const offset = Number(url.searchParams.get("offset"));
                return [
                    200,
                    page(
                        Array.from({ length: 100 }, (_, index) =>
                            conversation(`t${offset + index}`),
                        ),
                        250,
                    ),
                ];
            },
        });
        renderProvider();
        await waitFor(() => expect(text("rows")).toContain("t0,"));
        const asked = (offset: number) =>
            requests.filter((request) =>
                request.path.includes(`offset=${offset}&`),
            ).length;
        act(() => kept.mail!.need(150, 160));
        await waitFor(() => expect(text("rows")).toContain("t150"));

        // Ask again for the second page, as a push brings the first alone,
        // showing what was there until it comes
        act(() => FakeEventSource.sources[0].emit("mail"));
        await waitFor(() => expect(asked(0)).toBe(2));
        await act(async () => undefined);
        expect(text("rows")).toContain("t150");
        expect(asked(100)).toBe(1);
        act(() => kept.mail!.need(150, 160));
        await waitFor(() => expect(asked(100)).toBe(2));
        act(() => kept.mail!.need(150, 160));
        expect(asked(100)).toBe(2);

        // Shift a hole into the end of the second page with a row that leaves
        act(() => kept.mail!.archive("t0"));
        act(() => kept.mail!.need(199, 199));
        await waitFor(() => expect(asked(100)).toBe(3));
    });

    it.each(["list", "focus", "split"])(
        "keeps the conversation open past the first page in its place after a push, in %s",
        async (view) => {
            window.localStorage.setItem(VIEW_KEY, view);
            vi.stubGlobal("EventSource", FakeEventSource);
            FakeEventSource.sources = [];
            const box = many(250);
            const requests = server({
                "GET /api/conversations": (_, url) => box.list(url),
            });
            renderProvider();
            await waitFor(() => expect(text("rows")).toContain("t0,"));
            act(() => kept.mail!.need(150, 160));
            await waitFor(() => expect(text("rows")).toContain("t150"));
            act(() => kept.mail!.open("t150"));

            box.arrive("new");
            act(() => FakeEventSource.sources[0].emit("mail"));
            await waitFor(() => expect(text("rows")).toContain("new,t0"));

            // Read its page again, which a list that is hidden doesn't ask for
            await waitFor(() => expect(askedFrom(requests, 100)).toBe(2));
            expect(text("rows")?.split(",")[151]).toBe("t150");

            act(() => kept.mail!.step(1));
            expect(text("chosen")).toBe("t151 t151 t151");
            act(() => kept.mail!.step(-1));
            act(() => kept.mail!.step(-1));
            expect(text("chosen")).toBe("t149 t149 t149");

            act(() => kept.mail!.archive());
            await waitFor(() =>
                expect(patches(requests).at(-1)).toEqual({
                    threads: ["t149"],
                    from: "inbox",
                    folder: "archive",
                }),
            );
        },
    );

    it("asks ahead for the page after the one of the conversation that shows", async () => {
        window.localStorage.setItem(VIEW_KEY, "list");
        const box = many(250);
        const requests = server({
            "GET /api/conversations": (_, url) => box.list(url),
        });
        renderProvider();
        await waitFor(() => expect(text("rows")).toContain("t0,"));

        act(() => kept.mail!.open("t80"));
        expect(askedFrom(requests, 100)).toBe(0);
        act(() => kept.mail!.open("t99"));

        await waitFor(() => expect(text("rows")).toContain("t100"));
        act(() => kept.mail!.step(1));
        expect(text("chosen")).toBe("t100 t100 t100");
    });

    it("moves from its folder a conversation that another client took out of the list", async () => {
        window.localStorage.setItem(VIEW_KEY, "focus");
        vi.stubGlobal("EventSource", FakeEventSource);
        FakeEventSource.sources = [];
        const box = many(3);
        const requests = server({
            "GET /api/conversations": (_, url) => box.list(url),
            "PATCH /api/conversations": () => [200, { ids: [], folders: {} }],
        });
        renderProvider();
        await waitFor(() => expect(text("rows")).toBe("t0,t1,t2"));
        act(() => kept.mail!.open("t1"));

        box.leave("t1");
        act(() => FakeEventSource.sources[0].emit("mail"));
        await waitFor(() => expect(text("rows")).toBe("t0,t2"));
        expect(text("chosen")).toBe("t1 t1 t1");
        act(() => kept.mail!.archive());

        // Go on to the next, as there is nothing of it to put back
        await waitFor(() =>
            expect(patches(requests).at(-1)).toEqual({
                threads: ["t1"],
                from: "inbox",
                folder: "archive",
            }),
        );
        await act(async () => undefined);
        expect(text("chosen")).toBe("t2 t2 t2");
        expect(text("toast")).toBe("");
    });

    it("asks again for a refresh asked before a move, which would bring its row back", async () => {
        vi.stubGlobal("EventSource", FakeEventSource);
        FakeEventSource.sources = [];
        const box = many(3);
        let answer: () => void = () => {};
        let slow = false;
        const requests = server({
            "GET /api/conversations": (_, url) => {
                const now = box.list(url);
                if (!slow) return now;
                slow = false;
                return new Promise((resolve) => (answer = () => resolve(now)));
            },
            "PATCH /api/conversations": () => {
                box.leave("t0");
                return [200, { ids: ["t0-1"], folders: { "t0-1": "inbox" } }];
            },
        });
        renderProvider();
        await waitFor(() => expect(text("rows")).toBe("t0,t1,t2"));

        slow = true;
        act(() => FakeEventSource.sources[0].emit("mail"));
        act(() => kept.mail!.archive("t0"));
        await waitFor(() => expect(text("toast")).toBe("Archived"));
        const before = askedFrom(requests, 0);
        await act(async () => answer());

        expect(text("rows")).toBe("t1,t2");
        await waitFor(() => expect(askedFrom(requests, 0)).toBe(before + 1));
        await waitFor(() => expect(text("rows")).toBe("t1,t2"));
    });

    it("asks again once a move ends for a refresh that came while it was on its way", async () => {
        vi.stubGlobal("EventSource", FakeEventSource);
        FakeEventSource.sources = [];
        const box = many(3);
        let done: () => void = () => {};
        const requests = server({
            "GET /api/conversations": (_, url) => box.list(url),
            "PATCH /api/conversations": () =>
                new Promise((resolve) => {
                    done = () => {
                        box.leave("t0");
                        resolve([
                            200,
                            { ids: ["t0-1"], folders: { "t0-1": "inbox" } },
                        ]);
                    };
                }),
        });
        renderProvider();
        await waitFor(() => expect(text("rows")).toBe("t0,t1,t2"));

        // Ask after the move, which the server hasn't made yet
        act(() => kept.mail!.archive("t0"));
        box.arrive("new");
        act(() => FakeEventSource.sources[0].emit("mail"));
        await act(async () => undefined);
        expect(text("rows")).toBe("t1,t2");
        const before = askedFrom(requests, 0);

        await act(async () => done());

        await waitFor(() => expect(text("rows")).toBe("new,t1,t2"));
        expect(askedFrom(requests, 0)).toBe(before + 1);
    });

    it("reads again a folder reached before the move into it ended", async () => {
        let done: () => void = () => {};
        let archived: Conversation[] = [conversation("old")];
        const requests = server({
            "GET /api/conversations": (_, url) => [
                200,
                page(
                    url.searchParams.get("folder") === "archive"
                        ? archived
                        : [conversation("a"), conversation("b")],
                ),
            ],
            "PATCH /api/conversations": () =>
                new Promise((resolve) => {
                    done = () => {
                        archived = [conversation("a"), conversation("old")];
                        resolve([
                            200,
                            { ids: ["a-1"], folders: { "a-1": "inbox" } },
                        ]);
                    };
                }),
        });
        renderProvider();
        await waitFor(() => expect(text("rows")).toBe("a,b"));

        act(() => kept.mail!.archive("a"));
        act(() => kept.mail!.go({ folder: "archive", query: "" }));
        await waitFor(() => expect(text("rows")).toBe("old"));
        await act(async () => done());

        await waitFor(() => expect(text("rows")).toBe("a,old"));
        expect(
            requests.filter((request) =>
                request.path.includes("folder=archive"),
            ),
        ).toHaveLength(2);
    });

    it("leaves out the answers of a folder that was left", async () => {
        const answers: Record<string, () => void> = {};
        const requests = server({
            "GET /api/conversations": (_, url) => {
                const folder = String(url.searchParams.get("folder"));
                return new Promise((resolve) => {
                    answers[folder] = () =>
                        resolve([200, page([conversation(folder)])]);
                });
            },
        });
        renderProvider();
        await waitFor(() => expect(answers.inbox).toBeDefined());
        const first = answers.inbox;

        act(() => kept.mail!.go({ folder: "sent", query: "" }));
        await act(async () => first());
        expect(text("rows")).toBe("");
        await act(async () => answers.sent());

        expect(text("rows")).toBe("sent");
        expect(askedFrom(requests, 0)).toBe(2);
    });

    it("asks again for a page asked before a move, which would show a row twice", async () => {
        const box = many(250);
        let answer: () => void = () => {};
        let slow = true;
        server({
            "GET /api/conversations": (_, url) => {
                const now = box.list(url);
                if (url.searchParams.get("offset") !== "100" || !slow)
                    return now;
                slow = false;
                return new Promise((resolve) => (answer = () => resolve(now)));
            },
            "PATCH /api/conversations": () => {
                box.leave("t0");
                return [200, { ids: ["t0-1"], folders: { "t0-1": "inbox" } }];
            },
        });
        renderProvider();
        await waitFor(() => expect(text("rows")).toContain("t0,"));

        act(() => kept.mail!.need(95, 120));
        act(() => kept.mail!.archive("t0"));
        await waitFor(() => expect(text("toast")).toBe("Archived"));
        await act(async () => answer());
        act(() => kept.mail!.need(95, 120));

        const rows = () => text("rows")!.split(",");
        await waitFor(() =>
            expect(rows().slice(98, 101)).toEqual(["t99", "t100", "t101"]),
        );
        expect(rows().filter((row) => row === "t100")).toHaveLength(1);
        expect(rows()).not.toContain("t0");
    });

    it("doesn't take out again, with a refresh asked before, a row that Undo put back", async () => {
        vi.stubGlobal("EventSource", FakeEventSource);
        FakeEventSource.sources = [];
        const box = many(3);
        const [first] = box.inbox;
        let answer: () => void = () => {};
        let slow = false;
        server({
            "GET /api/conversations": (_, url) => {
                const now = box.list(url);
                if (!slow) return now;
                slow = false;
                return new Promise((resolve) => (answer = () => resolve(now)));
            },
            "PATCH /api/conversations": () => {
                box.leave("t0");
                return [200, { ids: ["t0-1"], folders: { "t0-1": "inbox" } }];
            },
            "PATCH /api/messages": () => {
                box.inbox.unshift(first);
                return [200, { changed: 1 }];
            },
        });
        renderProvider();
        await waitFor(() => expect(text("rows")).toBe("t0,t1,t2"));
        act(() => kept.mail!.archive("t0"));
        await waitFor(() => expect(text("toast")).toBe("Archived"));

        slow = true;
        act(() => FakeEventSource.sources[0].emit("mail"));
        act(() => kept.toast!.toast!.undo!());
        expect(text("rows")).toBe("t0,t1,t2");
        await act(async () => answer());

        expect(text("rows")).toBe("t0,t1,t2");
    });

    it("steps through the conversations", async () => {
        server();
        await ready();

        act(() => {
            kept.mail!.step(1);
            kept.mail!.step(1);
        });

        expect(text("chosen")).toBe("c null c");
    });

    it("chooses a row and shows its details", async () => {
        server();
        await ready();

        act(() => kept.mail!.select("b"));
        act(() => kept.mail!.toggleInfo());

        expect(text("chosen")).toBe("b null b");
        expect(text("info")).toBe("true");
    });

    it("archives at once, and undoes it on the emails that moved", async () => {
        const requests = server();
        await ready();

        act(() => kept.mail!.archive());

        expect(text("rows")).toBe("b,c");
        expect(text("chosen")).toBe("b null b");
        await waitFor(() => expect(text("toast")).toBe("Archived"));
        expect(
            requests.find(
                (request) =>
                    request.body && "folder" in (request.body as object),
            )?.body,
        ).toEqual({ threads: ["a"], from: "inbox", folder: "archive" });

        act(() => kept.toast!.toast!.undo!());

        expect(text("rows")).toBe("a,b,c");
        await waitFor(() =>
            expect(requests.at(-2)).toMatchObject({
                method: "PATCH",
                path: "/api/messages",
                body: { ids: ["a-1", "a-2"], folder: "inbox" },
            }),
        );
    });

    it("tells when an archive can't be undone", async () => {
        server({ "PATCH /api/messages": () => [500, { error: "internal" }] });
        await ready();
        act(() => kept.mail!.archive("b"));
        await waitFor(() => expect(text("toast")).toBe("Archived"));

        act(() => kept.toast!.toast!.undo!());

        await waitFor(() =>
            expect(text("toast")).toBe("That couldn't be undone. Try again."),
        );
    });

    it("puts the row back, with a word, when the server refuses the move", async () => {
        server({
            "PATCH /api/conversations": () => [500, { error: "internal" }],
        });
        await ready();

        act(() => kept.mail!.later("b"));

        expect(text("rows")).toBe("a,c");
        await waitFor(() => expect(text("rows")).toBe("a,b,c"));
        expect(text("toast")).toBe("The email couldn't be moved. Try again.");
    });

    it("puts the row back, without a word, when nothing of it moved", async () => {
        server({
            "PATCH /api/conversations": () => [200, { ids: [], folders: {} }],
        });
        await ready();

        act(() => kept.mail!.archive("b"));

        expect(text("rows")).toBe("a,c");
        await waitFor(() => expect(text("rows")).toBe("a,b,c"));
        expect(text("toast")).toBe("");
    });

    it("undoes a move on its rows alone, keeping what changed since", async () => {
        server();
        await ready();
        act(() => kept.mail!.archive("a"));
        await waitFor(() => expect(text("toast")).toBe("Archived"));

        act(() => kept.mail!.toggleStar("c"));
        act(() => kept.toast!.toast!.undo!());

        expect(text("rows")).toBe("a,b,c");
        expect(text("flags")).toBe(",,s");
        expect(text("chosen")).toBe("a null a");
    });

    it("moves back to the inbox what is read later from Later", async () => {
        const requests = server();
        await ready();
        act(() => kept.mail!.go({ folder: "later", query: "" }));
        await waitFor(() => expect(text("rows")).toBe("a,b,c"));

        act(() => kept.mail!.later("c"));

        await waitFor(() => expect(text("toast")).toBe("Moved to Inbox"));
        expect(
            requests.filter((request) => request.method === "PATCH").at(-1)
                ?.body,
        ).toEqual({ threads: ["c"], from: "later", folder: "inbox" });
    });

    it("undoes a move from a search back to the folder of each email", async () => {
        const requests = server(
            {
                "PATCH /api/conversations": () => [
                    200,
                    {
                        ids: ["a-1", "a-2", "a-3"],
                        folders: {
                            "a-1": "later",
                            "a-2": "sent",
                            "a-3": "later",
                        },
                    },
                ],
            },
            [conversation("a", {}, { folder: "later" }), conversation("b")],
        );
        renderProvider();
        await waitFor(() => expect(text("rows")).toBe("a,b"));
        act(() => kept.mail!.go({ folder: "inbox", query: "menu" }));
        await waitFor(() => expect(text("rows")).toBe("a,b"));

        act(() => kept.mail!.archive("a"));
        await waitFor(() => expect(text("toast")).toBe("Archived"));
        act(() => kept.toast!.toast!.undo!());

        await waitFor(() =>
            expect(
                requests
                    .filter((request) => request.path === "/api/messages")
                    .map((request) => request.body),
            ).toEqual([
                { ids: ["a-1", "a-3"], folder: "later" },
                { ids: ["a-2"], folder: "sent" },
            ]),
        );
        expect(
            requests.find(
                (request) =>
                    request.method === "PATCH" &&
                    (request.body as { folder?: string }).folder === "archive",
            )?.body,
        ).toEqual({ threads: ["a"], folder: "archive" });
    });

    it("does nothing to move when nothing is chosen", async () => {
        const requests = server({}, []);
        server({ "GET /api/conversations": () => [200, page([])] });
        renderProvider();
        await waitFor(() => expect(text("chosen")).toBe("null null null"));

        act(() => {
            kept.mail!.archive();
            kept.mail!.trash();
            kept.mail!.toggleRead();
            kept.mail!.toggleStar();
        });

        expect(requests.filter((request) => request.method !== "GET")).toEqual(
            [],
        );
    });

    it("moves to the trash with Undo", async () => {
        server();
        await ready();

        act(() => kept.mail!.trash("c"));

        expect(text("rows")).toBe("a,b");
        await waitFor(() => expect(text("toast")).toBe("Moved to Trash"));
    });

    it("deletes for good what is already in the trash", async () => {
        const requests = server();
        await ready();
        act(() => kept.mail!.go({ folder: "trash", query: "" }));
        await waitFor(() => expect(text("rows")).toBe("a,b,c"));

        act(() => kept.mail!.trash("b"));

        expect(text("rows")).toBe("a,c");
        await waitFor(() => expect(text("toast")).toBe("Deleted for good"));
        expect(
            requests.find((request) => request.method === "POST"),
        ).toMatchObject({
            path: "/api/conversations/delete",
            body: { threads: ["b"] },
        });
    });

    it("puts back what the trash couldn't delete", async () => {
        server({
            "POST /api/conversations/delete": () => [
                500,
                { error: "internal" },
            ],
        });
        await ready();
        act(() => kept.mail!.go({ folder: "trash", query: "" }));
        await waitFor(() => expect(text("rows")).toBe("a,b,c"));

        act(() => kept.mail!.trash("b"));

        await waitFor(() => expect(text("rows")).toBe("a,b,c"));
        expect(text("toast")).toBe("The email couldn't be deleted. Try again.");
    });

    it("puts back what the trash had nothing of to delete", async () => {
        server({
            "POST /api/conversations/delete": () => [200, { deleted: 0 }],
        });
        await ready();
        act(() => kept.mail!.go({ folder: "trash", query: "" }));
        await waitFor(() => expect(text("rows")).toBe("a,b,c"));

        act(() => kept.mail!.trash("b"));

        expect(text("rows")).toBe("a,c");
        await waitFor(() => expect(text("rows")).toBe("a,b,c"));
        expect(text("toast")).toBe("");
    });

    it("moves to the trash from a search of the trash", async () => {
        server();
        await ready();
        act(() => kept.mail!.go({ folder: "trash", query: "menu" }));
        await waitFor(() => expect(text("rows")).toBe("a,b,c"));

        act(() => kept.mail!.trash("a"));

        await waitFor(() => expect(text("toast")).toBe("Moved to Trash"));
    });

    it("marks as unread and as read at once", async () => {
        const requests = server();
        await ready();

        act(() => kept.mail!.toggleRead("b"));

        expect(text("flags")).toBe(",u,");
        await waitFor(() =>
            expect(
                requests.some(
                    (request) =>
                        JSON.stringify(request.body) ===
                        JSON.stringify({ threads: ["b"], seen: false }),
                ),
            ).toBe(true),
        );
    });

    it("keeps the conversation that shows unread once marked so", async () => {
        const requests = server();
        await ready();
        await waitFor(() => expect(text("shown")).toBe("a"));

        act(() => kept.mail!.toggleRead());

        await waitFor(() =>
            expect(patches(requests)).toEqual([
                { threads: ["a"], seen: false },
            ]),
        );
        await new Promise((resolve) => setTimeout(resolve));
        expect(text("flags")).toBe("u,,");
        expect(patches(requests)).toHaveLength(1);
    });

    it("reads, flags and stars in the trash the emails of the trash alone", async () => {
        const requests = server({
            "GET /api/conversations": (_, url) => [
                200,
                page([
                    conversation(
                        url.searchParams.get("folder") === "trash" ? "t" : "a",
                        { unread: true },
                    ),
                ]),
            ],
            "GET /api/conversations/t": () => [
                200,
                {
                    thread: "t",
                    messages: [
                        message({ id: "t-1", folder: "sent", seen: false }),
                        message({ id: "t-2", folder: "trash", seen: false }),
                    ],
                    earlier: 0,
                },
            ],
        });
        renderProvider();
        await waitFor(() => expect(text("rows")).toBe("a"));

        act(() => kept.mail!.go({ folder: "trash", query: "" }));
        await waitFor(() => expect(text("emails")).toContain("t-2"));
        await waitFor(() => expect(text("flags")).toBe(""));
        act(() => kept.mail!.toggleStar());
        act(() => kept.mail!.toggleRead());

        // Leave out the reading of the email that showed before
        expect(
            patches(requests).filter(({ threads }) => threads.includes("t")),
        ).toEqual([
            { threads: ["t"], from: "trash", seen: true },
            { threads: ["t"], from: "trash", starred: true },
            { threads: ["t"], from: "trash", seen: false },
        ]);
        expect(text("emails")).toBe("t-1*,t-2*+");
    });

    it("leaves the trash out of the flags of a search begun there", async () => {
        const requests = server();
        await ready();
        act(() => kept.mail!.go({ folder: "trash", query: "sea" }));
        await waitFor(() => expect(text("rows")).toBe("a,b,c"));

        act(() => kept.mail!.toggleStar("b"));

        expect(patches(requests)).toEqual([{ threads: ["b"], starred: true }]);
    });

    it("puts the read flag back when the server refuses it", async () => {
        server({
            "PATCH /api/conversations": () => [500, { error: "internal" }],
        });
        await ready();

        act(() => kept.mail!.toggleRead("b"));

        await waitFor(() => expect(text("flags")).toBe(",,"));
        expect(text("toast")).toBe("The change couldn't be saved. Try again.");
    });

    it("stars at once, and puts the star back when the server refuses it", async () => {
        let refuse = false;
        server({
            "PATCH /api/conversations": () =>
                refuse
                    ? [500, { error: "internal" }]
                    : [200, { ids: ["c-1"], folders: { "c-1": "inbox" } }],
        });
        await ready();

        act(() => kept.mail!.toggleStar("c"));

        expect(text("flags")).toBe(",,s");

        refuse = true;
        act(() => kept.mail!.toggleStar("c"));

        expect(text("flags")).toBe(",,");
        await waitFor(() => expect(text("flags")).toBe(",,s"));
        expect(text("toast")).toBe("The change couldn't be saved. Try again.");
    });

    it("reads, flags and moves a conversation that has no row in the list, by its emails", async () => {
        const requests = server({
            "GET /api/conversations/x": () => [
                200,
                {
                    thread: "x",
                    messages: [
                        message({ id: "x-1", thread: "x", seen: false }),
                    ],
                    earlier: 0,
                },
            ],
        });
        await ready();

        act(() => kept.mail!.open("x"));

        await waitFor(() => expect(text("emails")).toBe("x-1"));
        expect(patches(requests)).toEqual([{ threads: ["x"], seen: true }]);

        act(() => kept.mail!.toggleStar());
        expect(text("emails")).toBe("x-1+");
        act(() => kept.mail!.toggleRead());
        expect(text("emails")).toBe("x-1*+");
        act(() => kept.mail!.archive());

        await waitFor(() => expect(text("toast")).toBe("Archived"));
        expect(patches(requests).slice(1)).toEqual([
            { threads: ["x"], starred: true },
            { threads: ["x"], seen: false },
            { threads: ["x"], folder: "archive" },
        ]);
        expect(text("rows")).toBe("a,b,c");
    });

    it("moves to the trash, rather than deletes, a conversation of the trash that has no row", async () => {
        const requests = server({
            "GET /api/conversations/x": () => [
                200,
                { thread: "x", messages: [message({ id: "x-1" })], earlier: 0 },
            ],
        });
        await ready();
        act(() => kept.mail!.go({ folder: "trash", query: "" }));
        await waitFor(() => expect(text("rows")).toBe("a,b,c"));

        act(() => kept.mail!.open("x"));
        act(() => kept.mail!.trash());

        await waitFor(() => expect(text("toast")).toBe("Moved to Trash"));
        expect(patches(requests).at(-1)).toEqual({
            threads: ["x"],
            folder: "trash",
        });
    });

    it("leaves the flags of a conversation that hasn't come yet alone", async () => {
        const requests = server();
        await ready();
        act(() => kept.mail!.open("x"));

        act(() => {
            kept.mail!.toggleRead();
            kept.mail!.toggleStar();
        });

        expect(patches(requests)).toEqual([]);
    });

    it("puts back the flags of a conversation away from the list when the server refuses them", async () => {
        let refuse = false;
        server({
            "GET /api/conversations/x": () => [
                200,
                {
                    thread: "x",
                    messages: [message({ id: "x-1", seen: true })],
                    earlier: 0,
                },
            ],
            "PATCH /api/conversations": () =>
                refuse
                    ? [500, { error: "internal" }]
                    : [200, { ids: ["x-1"], folders: {} }],
        });
        await ready();
        act(() => kept.mail!.open("x"));
        await waitFor(() => expect(text("emails")).toBe("x-1"));

        refuse = true;
        act(() => kept.mail!.toggleStar());

        expect(text("emails")).toBe("x-1+");
        await waitFor(() => expect(text("emails")).toBe("x-1"));
        expect(text("toast")).toBe("The change couldn't be saved. Try again.");
    });

    it("brings in the new email the server pushes, at the top", async () => {
        vi.stubGlobal("EventSource", FakeEventSource);
        FakeEventSource.sources = [];
        let inbox = ["a", "b", "c"];
        const requests = server({
            "GET /api/conversations": () => [
                200,
                page(inbox.map((thread) => conversation(thread))),
            ],
        });
        const { unmount } = renderProvider();
        await waitFor(() => expect(text("rows")).toBe("a,b,c"));
        const [source] = FakeEventSource.sources;
        expect(source.url).toBe("/api/events");

        inbox = ["new", "a", "b", "c"];
        act(() => source.emit("mail"));

        await waitFor(() => expect(text("rows")).toBe("new,a,b,c"));
        expect(text("fresh")).toBe("new");
        expect(
            requests.filter((request) => request.path === "/api/counts").length,
        ).toBeGreaterThan(1);

        unmount();

        expect(source.closed).toBe(true);
    });

    it("slides the new email the server pushes in, as its transition draws it", async () => {
        vi.stubGlobal("EventSource", FakeEventSource);
        FakeEventSource.sources = [];
        const started = fakeTransitions();
        let inbox = ["a", "b"];
        server({
            "GET /api/conversations": () => [
                200,
                page(inbox.map((thread) => conversation(thread))),
            ],
        });
        renderProvider();
        await waitFor(() => expect(text("rows")).toBe("a,b"));

        inbox = ["new", "a", "b"];
        act(() => FakeEventSource.sources[0].emit("mail"));

        await waitFor(() => expect(started).toHaveLength(1));
        expect(document.documentElement.dataset.move).toBe("arrive");
        expect(text("rows")).toBe("a,b");

        act(() => started[0].draw());
        expect(text("rows")).toBe("new,a,b");
        expect(text("fresh")).toBe("new");
    });

    it("draws a push without new email at once", async () => {
        vi.stubGlobal("EventSource", FakeEventSource);
        FakeEventSource.sources = [];
        const started = fakeTransitions();
        let inbox = [conversation("a"), conversation("b")];
        server({ "GET /api/conversations": () => [200, page(inbox)] });
        renderProvider();
        await waitFor(() => expect(text("flags")).toBe(","));

        inbox = [conversation("a", { unread: true }), conversation("b")];
        act(() => FakeEventSource.sources[0].emit("mail"));

        await waitFor(() => expect(text("flags")).toBe("u,"));
        expect(text("fresh")).toBe("");
        expect(started).toHaveLength(0);
    });

    it("catches up with what was pushed while the stream was away", async () => {
        vi.stubGlobal("EventSource", FakeEventSource);
        FakeEventSource.sources = [];
        const requests = server();
        await ready();
        const [source] = FakeEventSource.sources;
        const pages = () =>
            requests.filter((request) =>
                request.path.startsWith("/api/conversations?"),
            ).length;
        const before = pages();

        act(() => source.emit("open"));
        expect(pages()).toBe(before);
        act(() => source.emit("open"));

        await waitFor(() => expect(pages()).toBe(before + 1));
    });

    it("opens the stream again, later each time, when it is closed for good", async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        vi.stubGlobal("EventSource", FakeEventSource);
        FakeEventSource.sources = [];
        const requests = server();
        const { unmount } = renderProvider();
        await waitFor(() => expect(text("rows")).toBe("a,b,c"));
        const { sources } = FakeEventSource;
        act(() => sources[0].emit("open"));
        const before = askedFrom(requests, 0);

        // Leave alone a connection that the browser makes again
        act(() => sources[0].fail(false));
        await act(async () => vi.advanceTimersByTime(EVENTS_LONGEST));
        expect(sources).toHaveLength(1);

        act(() => sources[0].fail(true));
        await act(async () => vi.advanceTimersByTime(EVENTS_RETRY - 1));
        expect(sources).toHaveLength(1);
        await act(async () => vi.advanceTimersByTime(1));
        expect(sources).toHaveLength(2);

        act(() => sources[1].fail(true));
        await act(async () => vi.advanceTimersByTime(EVENTS_RETRY));
        expect(sources).toHaveLength(2);
        await act(async () => vi.advanceTimersByTime(EVENTS_RETRY));
        expect(sources).toHaveLength(3);

        // Catch up once it opens, and listen on, starting over if it closes again
        expect(askedFrom(requests, 0)).toBe(before);
        act(() => sources[2].emit("open"));
        expect(askedFrom(requests, 0)).toBe(before + 1);
        act(() => sources[2].emit("mail"));
        expect(askedFrom(requests, 0)).toBe(before + 2);
        act(() => sources[2].fail(true));
        await act(async () => vi.advanceTimersByTime(EVENTS_RETRY));
        expect(sources).toHaveLength(4);

        // Never wait longer than the longest
        for (let index = 3; index < 13; index++) {
            act(() => sources[index].fail(true));
            await act(async () => vi.advanceTimersByTime(EVENTS_LONGEST));
            expect(sources).toHaveLength(index + 2);
        }

        act(() => sources[13].fail(true));
        unmount();
        await act(async () => vi.advanceTimersByTime(EVENTS_LONGEST));
        expect(sources).toHaveLength(14);
        expect(sources[13].closed).toBe(true);
    });

    it("catches up with a stream that only opens at a later try", async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        vi.stubGlobal("EventSource", FakeEventSource);
        FakeEventSource.sources = [];
        const requests = server();
        renderProvider();
        await waitFor(() => expect(text("rows")).toBe("a,b,c"));
        const { sources } = FakeEventSource;

        act(() => sources[0].fail(true));
        await act(async () => vi.advanceTimersByTime(EVENTS_RETRY));
        const before = askedFrom(requests, 0);
        act(() => sources[1].emit("open"));

        expect(askedFrom(requests, 0)).toBe(before + 1);
    });

    it("signs out, rather than try again for ever, when the stream closed as the session ended", async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        vi.stubGlobal("EventSource", FakeEventSource);
        FakeEventSource.sources = [];
        let ended = false;
        server({
            "GET /api/counts": () =>
                ended
                    ? [401, { error: "unauthorized" }]
                    : [200, { folders: {}, kinds: {} }],
        });
        renderProvider();
        await waitFor(() => expect(text("rows")).toBe("a,b,c"));

        ended = true;
        act(() => FakeEventSource.sources[0].fail(true));
        await act(async () => vi.advanceTimersByTime(EVENTS_RETRY));

        await waitFor(() => expect(text("session")).toBe("signedOut"));
        const opened = FakeEventSource.sources.length;
        await act(async () => vi.advanceTimersByTime(EVENTS_LONGEST));
        expect(FakeEventSource.sources).toHaveLength(opened);
        expect(FakeEventSource.sources.at(-1)?.closed).toBe(true);
    });

    it("reads the conversation that shows again after a push, showing it until it comes", async () => {
        vi.stubGlobal("EventSource", FakeEventSource);
        FakeEventSource.sources = [];
        let starred = false;
        const requests = server({
            "GET /api/conversations/a": () => [
                200,
                {
                    thread: "a",
                    messages: [
                        message({
                            id: "a-1",
                            thread: "a",
                            seen: true,
                            starred,
                        }),
                    ],
                    earlier: 0,
                },
            ],
        });
        await ready();
        await waitFor(() => expect(text("emails")).toBe("a-1"));

        starred = true;
        act(() => FakeEventSource.sources[0].emit("mail"));

        expect(text("emails")).toBe("a-1");
        await waitFor(() => expect(text("emails")).toBe("a-1+"));
        expect(
            requests.filter(
                (request) => request.path === "/api/conversations/a",
            ),
        ).toHaveLength(2);
    });

    it("signs out when a push finds the session ended", async () => {
        vi.stubGlobal("EventSource", FakeEventSource);
        FakeEventSource.sources = [];
        let ended = false;
        server({
            "GET /api/conversations": () =>
                ended
                    ? [401, { error: "unauthorized" }]
                    : [200, page([conversation("a")])],
        });
        renderProvider();
        await waitFor(() => expect(text("rows")).toBe("a"));

        ended = true;
        act(() => FakeEventSource.sources[0].emit("mail"));

        await waitFor(() => expect(text("session")).toBe("signedOut"));
    });

    it("leaves a conversation that can't be read unshown", async () => {
        server({
            "GET /api/conversations/a": () => [500, { error: "internal" }],
        });
        await ready();

        await waitFor(() => expect(text("shown")).toBe("b"), {
            timeout: 50,
        }).catch(() => undefined);
        expect(text("shown")).toBe("");
        expect(text("toast")).toBe("");
    });

    it("brings the older emails of the conversation that shows, once, and keeps them when it is read again", async () => {
        vi.stubGlobal("EventSource", FakeEventSource);
        FakeEventSource.sources = [];
        const requests = server({
            "GET /api/conversations/a": (_, url) =>
                url.searchParams.get("before") === "a-3"
                    ? [
                          200,
                          {
                              thread: "a",
                              messages: [
                                  message({
                                      id: "a-1",
                                      thread: "a",
                                      seen: true,
                                  }),
                                  message({
                                      id: "a-2",
                                      thread: "a",
                                      seen: true,
                                  }),
                              ],
                              earlier: 0,
                          },
                      ]
                    : [
                          200,
                          {
                              thread: "a",
                              messages: [
                                  message({
                                      id: "a-3",
                                      thread: "a",
                                      seen: true,
                                  }),
                              ],
                              earlier: 2,
                          },
                      ],
        });
        await ready();
        await waitFor(() => expect(text("emails")).toBe("a-3"));
        expect(kept.mail!.conversation?.earlier).toBe(2);

        act(() => {
            kept.mail!.earlier();
            kept.mail!.earlier();
        });

        await waitFor(() => expect(text("emails")).toBe("a-1,a-2,a-3"));
        expect(kept.mail!.conversation?.earlier).toBe(0);
        const older = () =>
            requests.filter((request) => request.path.includes("before="));
        expect(older()).toHaveLength(1);
        expect(older()[0].path).toBe("/api/conversations/a?before=a-3");

        act(() => kept.mail!.earlier());
        expect(older()).toHaveLength(1);

        // Keep the emails brought before when it is read again with its newest alone
        act(() => FakeEventSource.sources[0].emit("mail"));
        await waitFor(() =>
            expect(
                requests.filter(
                    (request) => request.path === "/api/conversations/a",
                ),
            ).toHaveLength(2),
        );
        expect(text("emails")).toBe("a-1,a-2,a-3");
        expect(kept.mail!.conversation?.earlier).toBe(0);
    });

    it("tells when the older emails can't be read", async () => {
        server({
            "GET /api/conversations/a": (_, url) =>
                url.searchParams.has("before")
                    ? [500, { error: "internal" }]
                    : [
                          200,
                          {
                              thread: "a",
                              messages: [
                                  message({
                                      id: "a-3",
                                      thread: "a",
                                      seen: true,
                                  }),
                              ],
                              earlier: 2,
                          },
                      ],
        });
        await ready();
        await waitFor(() => expect(text("emails")).toBe("a-3"));

        act(() => kept.mail!.earlier());

        await waitFor(() =>
            expect(text("toast")).toBe(
                "Mailsis can't be reached. Check your connection.",
            ),
        );
        expect(text("emails")).toBe("a-3");
    });

    it("is only read inside its provider", () => {
        expect(() =>
            render(
                <SessionProvider>
                    <Probe />
                </SessionProvider>,
            ),
        ).toThrow("useMail must be used inside a MailProvider.");
    });
});
