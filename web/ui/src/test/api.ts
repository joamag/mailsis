import { vi } from "vitest";

/**
 * What a stand-in route answers: a status and a body, or a promise of them.
 */
type Answer = [number, unknown] | Promise<[number, unknown]>;

/**
 * Routes of the stand-in server, by method and path, such as `GET /api/session`.
 */
export type Routes = Record<string, (body: unknown, url: URL) => Answer>;

/**
 * Stands in for the server: every request is answered by its route, and a
 * route that isn't there answers 404. Returns the requests that were made.
 */
export function fakeApi(routes: Routes) {
    const requests: { method: string; path: string; body: unknown }[] = [];
    const fetch = vi.fn(async (input: string, init: RequestInit = {}) => {
        const url = new URL(input, "http://localhost");
        const method = init.method ?? "GET";
        const body =
            typeof init.body === "string" ? JSON.parse(init.body) : init.body;
        requests.push({ method, path: url.pathname + url.search, body });
        const route = routes[`${method} ${url.pathname}`];
        const [status, answer] = route
            ? await route(body, url)
            : [404, { error: "not_found" }];
        return new Response(
            typeof answer === "string" ? answer : JSON.stringify(answer),
            { status },
        );
    });
    vi.stubGlobal("fetch", fetch);
    return requests;
}

/**
 * The signed-in user of the tests.
 */
export const NORA = {
    address: "nora@example.com",
    name: "Nora Vale",
    csrf: "token",
};
