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
