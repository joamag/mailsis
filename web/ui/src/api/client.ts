import type {
    ConversationPage,
    ConversationView,
    Folder,
    Kind,
    PersonStats,
    SessionView,
    UnreadCounts,
    Upload,
} from "./types";

/**
 * A request the server refused, with its status and the short code it gave,
 * or `offline` when the server could not be reached.
 */
export class ApiError extends Error {
    readonly status: number;
    readonly code: string;

    constructor(status: number, code: string) {
        super(`${status} ${code}`);
        this.name = "ApiError";
        this.status = status;
        this.code = code;
    }
}

/**
 * The CSRF token of the session, which every change carries.
 */
let csrf = "";

/**
 * The address of the user the token belongs to.
 */
let owner = "";

/**
 * Keeps the CSRF token of the session, told by the server when signing in,
 * and the address of its user.
 */
export function keepCsrf(token: string, address = "") {
    csrf = token;
    owner = address;
}

/**
 * Reads the CSRF token of the session again, as signing in from another
 * tab gives the session a new one, telling whether it is still the same
 * user's, whose changes may then be sent again.
 */
async function renewCsrf() {
    const session = await request<SessionView>("GET", "/api/session");
    if (!owner || session.address !== owner) return false;
    csrf = session.csrf;
    return true;
}

/**
 * Reads the answer of a request, throwing the error it is when refused.
 */
async function answerOf<T>(response: Response): Promise<T> {
    if (!response.ok) {
        const answer = await response.json().catch(() => ({}));
        throw new ApiError(response.status, answer.error ?? "unknown");
    }
    return response.json() as Promise<T>;
}

/**
 * Sends a request to the API, as JSON, and reads its answer as JSON. A
 * change refused for its CSRF token is sent once more with a renewed one,
 * and a deletion goes on even as the page closes.
 */
async function request<T>(
    method: string,
    path: string,
    body?: unknown,
    renew = true,
): Promise<T> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (method !== "GET") headers["X-Mailsis-CSRF"] = csrf;
    let response: Response;
    try {
        response = await fetch(path, {
            method,
            headers,
            credentials: "same-origin",
            keepalive: method === "DELETE",
            body: body === undefined ? undefined : JSON.stringify(body),
        });
    } catch {
        throw new ApiError(0, "offline");
    }
    if (response.status === 403 && method !== "GET" && renew) {
        if (await renewCsrf()) return request<T>(method, path, body, false);
    }
    return answerOf<T>(response);
}

/**
 * An email to send, as the server takes it.
 */
export type Outgoing = {
    to: string[];
    cc: string[];
    bcc: string[];
    subject: string;
    body: string;
    reply_to?: string;
    forward?: string;
    uploads: string[];
};

/**
 * Which conversations to list.
 */
export type ListQuery = {
    folder?: Folder;
    kind?: Kind;
    q?: string;
    offset?: number;
    limit?: number;
};

/**
 * What a change does to some emails.
 */
export type Change = {
    seen?: boolean;
    starred?: boolean;
    folder?: Folder;
};

/**
 * The calls of the API, one for each route of the server.
 */
export const api = {
    session: () => request<SessionView>("GET", "/api/session"),
    signIn: (address: string, password: string) =>
        request<SessionView>("POST", "/api/session", { address, password }),
    signOut: () => request<object>("DELETE", "/api/session"),
    counts: () => request<UnreadCounts>("GET", "/api/counts"),
    conversations: (query: ListQuery) => {
        const params = new URLSearchParams();
        for (const [key, value] of Object.entries(query)) {
            if (value !== undefined) params.set(key, String(value));
        }
        return request<ConversationPage>("GET", `/api/conversations?${params}`);
    },
    conversation: (thread: string, trash = false, before?: string) => {
        const params = new URLSearchParams();
        if (trash) params.set("trash", "true");
        if (before) params.set("before", before);
        const query = String(params);
        return request<ConversationView>(
            "GET",
            `/api/conversations/${encodeURIComponent(thread)}${query ? `?${query}` : ""}`,
        );
    },
    update: (ids: string[], change: Change) =>
        request<{ changed: number }>("PATCH", "/api/messages", {
            ids,
            ...change,
        }),
    remove: (ids: string[]) =>
        request<{ deleted: number }>("POST", "/api/messages/delete", { ids }),
    updateConversations: (
        threads: string[],
        change: Change & { from?: Folder },
    ) =>
        request<{ ids: string[]; folders: Record<string, Folder> }>(
            "PATCH",
            "/api/conversations",
            {
                threads,
                ...change,
            },
        ),
    removeConversations: (threads: string[]) =>
        request<{ deleted: number }>("POST", "/api/conversations/delete", {
            threads,
        }),
    draft: () => request<{ draft: unknown }>("GET", "/api/draft"),
    saveDraft: (draft: unknown) => request<object>("PUT", "/api/draft", draft),
    dropDraft: () => request<object>("DELETE", "/api/draft"),
    upload: async (file: File, renew = true): Promise<Upload> => {
        const response = await fetch(
            `/api/uploads?name=${encodeURIComponent(file.name)}`,
            {
                method: "POST",
                credentials: "same-origin",
                headers: {
                    "Content-Type": file.type || "application/octet-stream",
                    "X-Mailsis-CSRF": csrf,
                },
                body: file,
            },
        ).catch(() => {
            throw new ApiError(0, "offline");
        });
        if (response.status === 403 && renew && (await renewCsrf())) {
            return api.upload(file, false);
        }
        return answerOf<Upload>(response);
    },
    dropUpload: (id: string) =>
        request<object>("DELETE", `/api/uploads/${encodeURIComponent(id)}`),
    send: (outgoing: Outgoing) =>
        request<{ id: string; send_at: number; wait: number }>(
            "POST",
            "/api/send",
            outgoing,
        ),
    undo: (id: string) =>
        request<object>("POST", `/api/send/${encodeURIComponent(id)}/undo`),
    person: (address: string, thread?: string) =>
        request<PersonStats>(
            "GET",
            `/api/people/${encodeURIComponent(address)}${
                thread ? `?thread=${encodeURIComponent(thread)}` : ""
            }`,
        ),
    raw: async (id: string) => {
        const response = await fetch(rawUrl(id), {
            credentials: "same-origin",
        }).catch(() => {
            throw new ApiError(0, "offline");
        });
        if (!response.ok) throw new ApiError(response.status, "unknown");
        return response.text();
    },
};

/**
 * Where the raw content of an email is served.
 */
export const rawUrl = (id: string) =>
    `/api/messages/${encodeURIComponent(id)}/raw`;

/**
 * Where the cleaned HTML of an email is served, with the pictures of other
 * sites or without them.
 */
export const htmlUrl = (id: string, pictures = false) =>
    `/api/messages/${encodeURIComponent(id)}/html${pictures ? "?pictures=true" : ""}`;

/**
 * Where a file attached to an email is served, to open or to download.
 */
export const fileUrl = (id: string, index: number, download = false) =>
    `/api/messages/${encodeURIComponent(id)}/files/${index}${download ? "?download=true" : ""}`;
