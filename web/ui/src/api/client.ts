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
 * Keeps the CSRF token of the session, told by the server when signing in.
 */
export function keepCsrf(token: string) {
    csrf = token;
}

/**
 * Sends a request to the API, as JSON, and reads its answer as JSON.
 */
async function request<T>(
    method: string,
    path: string,
    body?: unknown,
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
            body: body === undefined ? undefined : JSON.stringify(body),
        });
    } catch {
        throw new ApiError(0, "offline");
    }
    if (!response.ok) {
        const answer = await response.json().catch(() => ({}));
        throw new ApiError(response.status, answer.error ?? "unknown");
    }
    return response.json() as Promise<T>;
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
    conversation: (thread: string, trash = false) =>
        request<ConversationView>(
            "GET",
            `/api/conversations/${encodeURIComponent(thread)}${trash ? "?trash=true" : ""}`,
        ),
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
        request<{ ids: string[] }>("PATCH", "/api/conversations", {
            threads,
            ...change,
        }),
    removeConversations: (threads: string[]) =>
        request<{ deleted: number }>("POST", "/api/conversations/delete", {
            threads,
        }),
    draft: () => request<{ draft: unknown }>("GET", "/api/draft"),
    saveDraft: (draft: unknown) => request<object>("PUT", "/api/draft", draft),
    dropDraft: () => request<object>("DELETE", "/api/draft"),
    upload: async (file: File) => {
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
        if (!response.ok) {
            const answer = await response.json().catch(() => ({}));
            throw new ApiError(response.status, answer.error ?? "unknown");
        }
        return (await response.json()) as Upload;
    },
    dropUpload: (id: string) =>
        request<object>("DELETE", `/api/uploads/${encodeURIComponent(id)}`),
    send: (outgoing: Outgoing) =>
        request<{ id: string; send_at: number }>("POST", "/api/send", outgoing),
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
