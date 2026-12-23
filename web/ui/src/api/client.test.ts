import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, fileUrl, htmlUrl, keepCsrf, rawUrl } from "./client";

/**
 * Answers every request with the given status and body, and keeps them.
 */
const answer = (status: number, body: unknown) => {
    const fetch = vi.fn(
        async () =>
            new Response(
                typeof body === "string" ? body : JSON.stringify(body),
                { status },
            ),
    );
    vi.stubGlobal("fetch", fetch);
    return fetch;
};

/**
 * Answers the requests in turn with the statuses and bodies given, and keeps them.
 */
const answers = (...replies: [number, unknown][]) => {
    const fetch = vi.fn(async () => {
        const [status, body] = replies.shift() ?? [500, {}];
        return new Response(JSON.stringify(body), { status });
    });
    vi.stubGlobal("fetch", fetch);
    return fetch;
};

/**
 * The request a stand-in for fetch was asked for.
 */
const sent = (fetch: ReturnType<typeof answer>, call = 0) => {
    const [path, init] = fetch.mock.calls[call] as unknown as [
        string,
        RequestInit,
    ];
    return {
        path,
        method: init.method,
        headers: init.headers as Record<string, string>,
        keepalive: init.keepalive,
        body: init.body ? JSON.parse(init.body as string) : undefined,
    };
};

afterEach(() => {
    vi.unstubAllGlobals();
    keepCsrf("");
});

describe("ApiError", () => {
    it("keeps the status and the code of a refusal", () => {
        const error = new ApiError(400, "wrong");

        expect(error.status).toBe(400);
        expect(error.code).toBe("wrong");
        expect(error.message).toBe("400 wrong");
        expect(error.name).toBe("ApiError");
    });
});

describe("keepCsrf", () => {
    it("sends the token with every change, and not with reads", async () => {
        const fetch = answer(200, {});
        keepCsrf("token");

        await api.signOut();
        await api.counts();

        expect(sent(fetch, 0).headers["X-Mailsis-CSRF"]).toBe("token");
        expect(sent(fetch, 1).headers["X-Mailsis-CSRF"]).toBeUndefined();
    });

    it("lets a deletion go on as the page closes, and nothing else", async () => {
        const fetch = answer(200, {});

        await api.dropUpload("u");
        await api.saveDraft({});

        expect(sent(fetch, 0).keepalive).toBe(true);
        expect(sent(fetch, 1).keepalive).toBe(false);
    });

    it("sends a change refused for its token once more, with the token of the session now", async () => {
        const fetch = answers(
            [403, { error: "forbidden" }],
            [200, { address: "nora@example.com", csrf: "new" }],
            [200, { deleted: 1 }],
        );
        keepCsrf("old", "nora@example.com");

        expect(await api.remove(["a"])).toEqual({ deleted: 1 });

        expect(sent(fetch, 1)).toMatchObject({ path: "/api/session" });
        expect(sent(fetch, 2)).toMatchObject({
            path: "/api/messages/delete",
            body: { ids: ["a"] },
        });
        expect(sent(fetch, 2).headers["X-Mailsis-CSRF"]).toBe("new");
    });

    it("sends a change once more at most, and never for another user", async () => {
        const fetch = answers(
            [403, { error: "forbidden" }],
            [200, { address: "nora@example.com", csrf: "new" }],
            [403, { error: "forbidden" }],
        );
        keepCsrf("old", "nora@example.com");

        await expect(api.remove(["a"])).rejects.toMatchObject({ status: 403 });
        expect(fetch).toHaveBeenCalledTimes(3);

        const other = answers(
            [403, { error: "forbidden" }],
            [200, { address: "ravi@example.com", csrf: "his" }],
        );

        await expect(api.remove(["a"])).rejects.toMatchObject({ status: 403 });
        expect(other).toHaveBeenCalledTimes(2);

        // Send nothing again without a user signed in
        keepCsrf("");
        const none = answers(
            [403, { error: "forbidden" }],
            [200, { address: "nora@example.com", csrf: "new" }],
        );

        await expect(api.remove(["a"])).rejects.toMatchObject({ status: 403 });
        expect(none).toHaveBeenCalledTimes(2);
    });

    it("doesn't read the session again for a refused read", async () => {
        const fetch = answers([403, { error: "forbidden" }]);
        keepCsrf("old", "nora@example.com");

        await expect(api.counts()).rejects.toMatchObject({ status: 403 });
        expect(fetch).toHaveBeenCalledTimes(1);
    });
});

describe("api", () => {
    it("reads the session", async () => {
        const fetch = answer(200, { address: "nora@example.com" });

        const session = await api.session();

        expect(session.address).toBe("nora@example.com");
        expect(sent(fetch)).toMatchObject({
            path: "/api/session",
            method: "GET",
        });
    });

    it("signs in with an address and a password, as JSON", async () => {
        const fetch = answer(200, { address: "nora@example.com" });

        await api.signIn("nora@example.com", "secret");

        const request = sent(fetch);
        expect(request.method).toBe("POST");
        expect(request.headers["Content-Type"]).toBe("application/json");
        expect(request.body).toEqual({
            address: "nora@example.com",
            password: "secret",
        });
    });

    it("tells the code of a refusal", async () => {
        answer(400, { error: "wrong" });

        await expect(api.signIn("nora@example.com", "x")).rejects.toEqual(
            new ApiError(400, "wrong"),
        );
    });

    it("tells a refusal without a code as unknown", async () => {
        answer(502, "Bad gateway");

        await expect(api.counts()).rejects.toMatchObject({
            status: 502,
            code: "unknown",
        });
    });

    it("tells a server that can't be reached as offline", async () => {
        vi.stubGlobal(
            "fetch",
            vi.fn(async () => {
                throw new TypeError("Failed to fetch");
            }),
        );

        await expect(api.counts()).rejects.toMatchObject({
            status: 0,
            code: "offline",
        });
    });

    it("lists conversations with only the parameters given", async () => {
        const fetch = answer(200, { total: 0, conversations: [] });

        await api.conversations({ folder: "inbox", q: "sea bass", limit: 50 });

        expect(sent(fetch).path).toBe(
            "/api/conversations?folder=inbox&q=sea+bass&limit=50",
        );
    });

    it("reads a conversation by its thread, from the trash when asked", async () => {
        const fetch = answer(200, { thread: "a", messages: [] });

        await api.conversation("menu/1@northpier.example");
        await api.conversation("a", true);

        expect(sent(fetch, 0).path).toBe(
            "/api/conversations/menu%2F1%40northpier.example",
        );
        expect(sent(fetch, 1).path).toBe("/api/conversations/a?trash=true");
    });

    it("reads the emails of a conversation before one of them", async () => {
        const fetch = answer(200, { thread: "a", messages: [], earlier: 0 });

        await api.conversation("a", false, "a/3");
        await api.conversation("a", true, "a-3");

        expect(sent(fetch, 0).path).toBe("/api/conversations/a?before=a%2F3");
        expect(sent(fetch, 1).path).toBe(
            "/api/conversations/a?trash=true&before=a-3",
        );
    });

    it("changes emails and deletes them", async () => {
        const fetch = answer(200, { changed: 1 });

        await api.update(["a"], { seen: true, folder: "archive" });
        await api.remove(["b"]);

        expect(sent(fetch, 0)).toMatchObject({
            path: "/api/messages",
            method: "PATCH",
            body: { ids: ["a"], seen: true, folder: "archive" },
        });
        expect(sent(fetch, 1)).toMatchObject({
            path: "/api/messages/delete",
            method: "POST",
            body: { ids: ["b"] },
        });
    });

    it("changes conversations and deletes them", async () => {
        const fetch = answer(200, { ids: ["a"] });

        await api.updateConversations(["t"], {
            from: "inbox",
            folder: "archive",
        });
        await api.removeConversations(["t"]);

        expect(sent(fetch, 0)).toMatchObject({
            path: "/api/conversations",
            method: "PATCH",
            body: { threads: ["t"], from: "inbox", folder: "archive" },
        });
        expect(sent(fetch, 1)).toMatchObject({
            path: "/api/conversations/delete",
            method: "POST",
            body: { threads: ["t"] },
        });
    });

    it("uploads a file as the body, sending it once more with a renewed token", async () => {
        const fetch = answers(
            [403, { error: "forbidden" }],
            [200, { address: "nora@example.com", csrf: "new" }],
            [
                200,
                {
                    id: "u1",
                    name: "a.txt",
                    content_type: "text/plain",
                    size: 1,
                },
            ],
        );
        keepCsrf("old", "nora@example.com");
        const file = new File(["a"], "a b.txt", { type: "text/plain" });

        expect(await api.upload(file)).toMatchObject({ id: "u1" });

        const [path, init] = fetch.mock.calls[2] as unknown as [
            string,
            RequestInit,
        ];
        expect(path).toBe("/api/uploads?name=a%20b.txt");
        expect(init.body).toBe(file);
        expect((init.headers as Record<string, string>)["X-Mailsis-CSRF"]).toBe(
            "new",
        );
    });

    it("tells an upload refused, or to a server that can't be reached", async () => {
        answers([400, { error: "uploads" }]);
        const file = new File([""], "a.bin");

        await expect(api.upload(file)).rejects.toEqual(
            new ApiError(400, "uploads"),
        );

        vi.stubGlobal(
            "fetch",
            vi.fn(async () => {
                throw new TypeError("Failed to fetch");
            }),
        );

        await expect(api.upload(file)).rejects.toMatchObject({
            code: "offline",
        });
    });

    it("reads the raw content of an email as text", async () => {
        answer(200, "Subject: Hi\r\n\r\nBody");

        expect(await api.raw("a")).toBe("Subject: Hi\r\n\r\nBody");
    });

    it("tells a raw email that can't be read", async () => {
        answer(404, { error: "not_found" });

        await expect(api.raw("a")).rejects.toMatchObject({ status: 404 });
    });

    it("tells a raw email from a server that can't be reached", async () => {
        vi.stubGlobal(
            "fetch",
            vi.fn(async () => {
                throw new TypeError("Failed to fetch");
            }),
        );

        await expect(api.raw("a")).rejects.toMatchObject({ code: "offline" });
    });
});

describe("urls", () => {
    it("names where the raw content, the HTML and the files are served", () => {
        expect(rawUrl("a/b")).toBe("/api/messages/a%2Fb/raw");
        expect(htmlUrl("a")).toBe("/api/messages/a/html");
        expect(htmlUrl("a", true)).toBe("/api/messages/a/html?pictures=true");
        expect(fileUrl("a", 2)).toBe("/api/messages/a/files/2");
        expect(fileUrl("a", 2, true)).toBe(
            "/api/messages/a/files/2?download=true",
        );
    });
});
