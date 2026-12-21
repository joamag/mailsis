import { describe, expect, it } from "vitest";
import { conversation, page } from "../test/mail";
import {
    INBOX,
    currentOf,
    initialMail,
    mailReducer,
    neighbourOf,
    placeKey,
} from "./mail";
import type { MailState, Place } from "./mail";

const KEY = placeKey(INBOX);

/**
 * A mailbox whose inbox holds the conversations a, b, c and d.
 */
const filled = (overrides: Partial<MailState> = {}): MailState => ({
    ...mailReducer(initialMail(), {
        type: "page",
        key: KEY,
        offset: 0,
        page: page(["a", "b", "c", "d"].map((thread) => conversation(thread))),
    }),
    ...overrides,
});

const threads = (state: MailState) => state.rows.map((row) => row?.thread);

describe("initialMail", () => {
    it("starts in the inbox, with nothing loaded yet", () => {
        expect(initialMail()).toEqual({
            place: INBOX,
            rows: [],
            ready: false,
            selected: null,
            open: null,
            info: false,
            counts: { folders: {}, kinds: {} },
            fresh: [],
        });
    });
});

describe("placeKey", () => {
    it("names a folder, a type and a search apart", () => {
        expect(placeKey(INBOX)).toBe("inbox||");
        expect(placeKey({ folder: "inbox", kind: "alerts", query: "" })).toBe(
            "inbox|alerts|",
        );
        expect(placeKey({ folder: "sent", query: "sea" })).toBe("sent||sea");
    });
});

describe("currentOf", () => {
    it("shows the open conversation in any view", () => {
        const state = filled({ open: "c" });

        expect(currentOf(state, "list")).toBe("c");
        expect(currentOf(state, "focus")).toBe("c");
    });

    it("shows the chosen row in Split, and nothing over the list otherwise", () => {
        const state = filled({ selected: "b" });

        expect(currentOf(state, "split")).toBe("b");
        expect(currentOf(state, "list")).toBeNull();
    });
});

describe("neighbourOf", () => {
    const rows = ["a", "b", "c"].map((thread) => conversation(thread));

    it("is the row below, or else the one above", () => {
        expect(neighbourOf(rows, "a")).toBe("b");
        expect(neighbourOf(rows, "c")).toBe("b");
    });

    it("is nobody for a row alone or not in the list", () => {
        expect(neighbourOf([rows[0]], "a")).toBeNull();
        expect(neighbourOf(rows, "z")).toBeNull();
    });
});

describe("mailReducer", () => {
    it("goes to another place, leaving the list and the open conversation behind", () => {
        const place: Place = { folder: "archive", query: "" };
        const state = mailReducer(
            filled({ open: "a", info: true, fresh: ["a"] }),
            { type: "place", place },
        );

        expect(state).toMatchObject({
            place,
            rows: [],
            ready: false,
            selected: null,
            open: null,
            info: false,
            fresh: [],
        });
    });

    it("fills the first page and chooses its first row", () => {
        const state = filled();

        expect(threads(state)).toEqual(["a", "b", "c", "d"]);
        expect(state.ready).toBe(true);
        expect(state.selected).toBe("a");
        expect(state.fresh).toEqual([]);
    });

    it("keeps holes for the rows of pages that haven't come", () => {
        const state = mailReducer(initialMail(), {
            type: "page",
            key: KEY,
            offset: 0,
            page: page([conversation("a")], 250),
        });

        expect(state.rows).toHaveLength(250);
        expect(state.rows[1]).toBeUndefined();
    });

    it("fills a later page in its place, keeping the chosen row", () => {
        const first = mailReducer(initialMail(), {
            type: "page",
            key: KEY,
            offset: 0,
            page: page([conversation("a")], 102),
        });

        const state = mailReducer(
            { ...first, selected: "a" },
            {
                type: "page",
                key: KEY,
                offset: 100,
                page: page(
                    [conversation("x"), conversation("y"), conversation("z")],
                    102,
                ),
            },
        );

        expect(state.rows).toHaveLength(102);
        expect(state.rows[100]?.thread).toBe("x");
        expect(state.rows[101]?.thread).toBe("y");
        expect(state.selected).toBe("a");
    });

    it("doesn't choose a row on a later page", () => {
        const state = mailReducer(initialMail(), {
            type: "page",
            key: KEY,
            offset: 100,
            page: page([conversation("x")], 101),
        });

        expect(state.ready).toBe(false);
        expect(state.selected).toBeNull();
    });

    it("chooses no row in a place with none", () => {
        const state = mailReducer(initialMail(), {
            type: "page",
            key: KEY,
            offset: 0,
            page: page([]),
        });

        expect(state.ready).toBe(true);
        expect(state.selected).toBeNull();
    });

    it("ignores a page of a place that was left", () => {
        const state = filled();

        expect(
            mailReducer(state, {
                type: "page",
                key: "archive||",
                offset: 0,
                page: page([conversation("z")]),
            }),
        ).toBe(state);
    });

    it("brings in new email at the top, telling which came", () => {
        const state = mailReducer(filled({ selected: "b" }), {
            type: "refresh",
            key: KEY,
            page: page(
                ["new", "a", "b", "c", "d"].map((thread) =>
                    conversation(thread),
                ),
                5,
            ),
        });

        expect(threads(state)).toEqual(["new", "a", "b", "c", "d"]);
        expect(state.fresh).toEqual(["new"]);
        expect(state.selected).toBe("b");
    });

    it("chooses the first row of a refresh when none was chosen, with nothing new yet", () => {
        const state = mailReducer(initialMail(), {
            type: "refresh",
            key: KEY,
            page: page([conversation("a")]),
        });

        expect(state.ready).toBe(true);
        expect(state.selected).toBe("a");
    });

    it("chooses nothing in a refresh of a place with nothing", () => {
        const state = mailReducer(initialMail(), {
            type: "refresh",
            key: KEY,
            page: page([]),
        });

        expect(state.selected).toBeNull();
    });

    it("ignores a refresh of a place that was left", () => {
        const state = filled();

        expect(
            mailReducer(state, {
                type: "refresh",
                key: "trash||",
                page: page([]),
            }),
        ).toBe(state);
    });

    it("chooses a row, folding the details of another one", () => {
        const state = mailReducer(filled({ info: true, fresh: ["a"] }), {
            type: "select",
            thread: "c",
        });

        expect(state.selected).toBe("c");
        expect(state.info).toBe(false);
        expect(state.fresh).toEqual([]);
    });

    it("keeps the details open when the same row is chosen again", () => {
        const state = mailReducer(filled({ info: true }), {
            type: "select",
            thread: "a",
        });

        expect(state.info).toBe(true);
    });

    it("steps the chosen row down and up, within the list", () => {
        let state = filled({ info: true });

        state = mailReducer(state, { type: "step", delta: 1 });
        expect(state.selected).toBe("b");
        expect(state.info).toBe(false);
        expect(state.open).toBeNull();

        state = mailReducer(state, { type: "step", delta: -1 });
        expect(state.selected).toBe("a");

        expect(mailReducer(state, { type: "step", delta: -1 })).toBe(state);
    });

    it("steps four rows for four presses, each from where the last left", () => {
        let state = filled();
        for (let press = 0; press < 3; press++) {
            state = mailReducer(state, { type: "step", delta: 1 });
        }

        expect(state.selected).toBe("d");
        expect(mailReducer(state, { type: "step", delta: 1 })).toBe(state);
    });

    it("steps the open conversation on", () => {
        const state = mailReducer(filled({ open: "b", selected: "b" }), {
            type: "step",
            delta: 1,
        });

        expect(state.open).toBe("c");
        expect(state.selected).toBe("c");
    });

    it("doesn't step through an empty list", () => {
        const state = initialMail();

        expect(mailReducer(state, { type: "step", delta: 1 })).toBe(state);
    });

    it("opens a conversation, which is chosen too", () => {
        const state = mailReducer(filled({ info: true }), {
            type: "open",
            thread: "c",
        });

        expect(state.open).toBe("c");
        expect(state.selected).toBe("c");
        expect(state.info).toBe(false);
    });

    it("closes back to the list, keeping the chosen row", () => {
        const state = mailReducer(
            filled({ open: "c", selected: "c", info: true }),
            { type: "open", thread: null },
        );

        expect(state.open).toBeNull();
        expect(state.selected).toBe("c");
    });

    it("keeps the details open when the same conversation opens again", () => {
        const state = mailReducer(filled({ open: "c", info: true }), {
            type: "open",
            thread: "c",
        });

        expect(state.info).toBe(true);
    });

    it("shows and folds the details", () => {
        expect(mailReducer(filled(), { type: "info", on: true }).info).toBe(
            true,
        );
    });

    it("keeps the unread counts", () => {
        const counts = { folders: { inbox: 3 }, kinds: { people: 2 } };

        expect(mailReducer(filled(), { type: "counts", counts }).counts).toBe(
            counts,
        );
    });

    it("changes the flags of some rows only", () => {
        const state = mailReducer(filled(), {
            type: "flags",
            threads: ["b"],
            change: { unread: true, starred: true },
        });

        expect(state.rows[1]).toMatchObject({ unread: true, starred: true });
        expect(state.rows[0]).toMatchObject({ unread: false, starred: false });

        const back = mailReducer(state, {
            type: "flags",
            threads: ["b"],
            change: { starred: false },
        });

        expect(back.rows[1]).toMatchObject({ unread: true, starred: false });
    });

    it("leaves the holes of the list as they are when flags change", () => {
        const state = mailReducer(initialMail(), {
            type: "page",
            key: KEY,
            offset: 0,
            page: page([conversation("a")], 3),
        });

        const changed = mailReducer(state, {
            type: "flags",
            threads: ["a"],
            change: { unread: true },
        });

        expect(changed.rows).toHaveLength(3);
        expect(changed.rows[2]).toBeUndefined();
    });

    it("takes a row out, the one below it taking its place", () => {
        const state = mailReducer(filled({ selected: "b", info: true }), {
            type: "remove",
            threads: ["b"],
            keepOpen: false,
        });

        expect(threads(state)).toEqual(["a", "c", "d"]);
        expect(state.selected).toBe("c");
        expect(state.info).toBe(false);
    });

    it("takes the last row out, the one above it taking its place", () => {
        const state = mailReducer(filled({ selected: "d" }), {
            type: "remove",
            threads: ["d"],
            keepOpen: false,
        });

        expect(state.selected).toBe("c");
    });

    it("moves the open conversation on to the next, in Split and Focus", () => {
        const state = mailReducer(filled({ selected: "b", open: "b" }), {
            type: "remove",
            threads: ["b"],
            keepOpen: true,
        });

        expect(state.open).toBe("c");
        expect(state.selected).toBe("c");
    });

    it("goes back to the list in List", () => {
        const state = mailReducer(filled({ selected: "b", open: "b" }), {
            type: "remove",
            threads: ["b"],
            keepOpen: false,
        });

        expect(state.open).toBeNull();
        expect(state.selected).toBe("c");
    });

    it("keeps the chosen row and its details when another row leaves", () => {
        const state = mailReducer(filled({ selected: "a", info: true }), {
            type: "remove",
            threads: ["c"],
            keepOpen: false,
        });

        expect(state.selected).toBe("a");
        expect(state.info).toBe(true);
    });

    it("chooses nothing when the last row leaves", () => {
        const one = mailReducer(initialMail(), {
            type: "page",
            key: KEY,
            offset: 0,
            page: page([conversation("a")]),
        });

        const state = mailReducer(one, {
            type: "remove",
            threads: ["a"],
            keepOpen: true,
        });

        expect(state.rows).toEqual([]);
        expect(state.selected).toBeNull();
        expect(state.open).toBeNull();
    });

    it("keeps the rows that haven't come when a row leaves", () => {
        const state = mailReducer(initialMail(), {
            type: "page",
            key: KEY,
            offset: 0,
            page: page(
                ["a", "b", "c"].map((thread) => conversation(thread)),
                250,
            ),
        });

        const after = mailReducer(state, {
            type: "remove",
            threads: ["a"],
            keepOpen: true,
        });

        expect(after.rows).toHaveLength(249);
        expect(threads(after).slice(0, 3)).toEqual(["b", "c", undefined]);
    });

    it("puts back the rows that left where they were, leaving alone what changed since", () => {
        const before = filled({ selected: "b", open: "b" });
        const removed = mailReducer(before, {
            type: "remove",
            threads: ["b"],
            keepOpen: true,
        });
        const changed = mailReducer(removed, {
            type: "flags",
            threads: ["d"],
            change: { starred: true },
        });

        const state = mailReducer(changed, {
            type: "putBack",
            key: KEY,
            rows: [{ index: 1, row: before.rows[1]! }],
            selected: "b",
            open: "b",
        });

        expect(threads(state)).toEqual(["a", "b", "c", "d"]);
        expect(state.rows[3]?.starred).toBe(true);
        expect(state.selected).toBe("b");
        expect(state.open).toBe("b");
    });

    it("keeps the chosen and the open conversation when they didn't leave", () => {
        const state = mailReducer(filled({ selected: "c", open: null }), {
            type: "putBack",
            key: KEY,
            rows: [{ index: 9, row: conversation("x") }],
            selected: null,
            open: null,
        });

        expect(threads(state)).toEqual(["a", "b", "c", "d", "x"]);
        expect(state.selected).toBe("c");
        expect(state.open).toBeNull();
    });

    it("doesn't put back a row that is there already, nor into another place", () => {
        const state = filled();
        const row = { index: 0, row: conversation("c") };

        expect(
            threads(
                mailReducer(state, {
                    type: "putBack",
                    key: KEY,
                    rows: [row],
                    selected: null,
                    open: null,
                }),
            ),
        ).toEqual(["a", "b", "c", "d"]);
        expect(
            mailReducer(state, {
                type: "putBack",
                key: "sent||",
                rows: [{ index: 0, row: conversation("x") }],
                selected: "x",
                open: null,
            }),
        ).toBe(state);
    });

    it("draws the copy of the state as it is, with what is new and its counts", () => {
        const copy = filled({
            fresh: ["a"],
            counts: { folders: { inbox: 4 }, kinds: {} },
        });

        expect(mailReducer(filled(), { type: "draw", state: copy })).toBe(copy);
    });
});
