import { act, render, screen, waitFor } from "@testing-library/react";
import { useLayoutEffect } from "react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Conversation } from "../api/types";
import { NORA, fakeApi } from "../test/api";
import type { Routes } from "../test/api";
import { FakeEventSource } from "../test/events";
import { conversation, message, page } from "../test/mail";
import { endTransitions, fakeTransitions } from "../test/motion";
import { MailProvider, useMail } from "./MailProvider";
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
        "PATCH /api/conversations": () => [200, { ids: ["a-1", "a-2"] }],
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

        // What was read ahead shows at once, without asking again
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

        // The first page is there already, and nothing past the list is asked for
        act(() => kept.mail!.need(0, 99));
        act(() => kept.mail!.need(240, 400));

        await waitFor(() => expect(pages()).toEqual(["0", "200"]));

        // A page that failed is asked for again, and one that came is not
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

    it("undoes a move from a search back to the folder of the conversation", async () => {
        const requests = server({}, [
            conversation("a", {}, { folder: "later" }),
            conversation("b"),
        ]);
        renderProvider();
        await waitFor(() => expect(text("rows")).toBe("a,b"));
        act(() => kept.mail!.go({ folder: "inbox", query: "menu" }));
        await waitFor(() => expect(text("rows")).toBe("a,b"));

        act(() => kept.mail!.archive("a"));
        await waitFor(() => expect(text("toast")).toBe("Archived"));
        act(() => kept.toast!.toast!.undo!());

        await waitFor(() =>
            expect(requests.at(-2)?.body).toEqual({
                ids: ["a-1", "a-2"],
                folder: "later",
            }),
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
                refuse ? [500, { error: "internal" }] : [200, { ids: [] }],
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
