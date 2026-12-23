import { describe, expect, it } from "vitest";
import { NOW, conversation, page } from "../test/mail";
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

/**
 * The conversations t0 to the one before `to`, from `from` on, t0 the newest.
 */
const run = (from: number, to: number) =>
    Array.from({ length: to - from }, (_, index) =>
        conversation(
            `t${from + index}`,
            {},
            { date: NOW - (from + index) * 60 * 1000 },
        ),
    );

/**
 * An inbox of 250 conversations, whose first two pages came.
 */
const long = (overrides: Partial<MailState> = {}): MailState => ({
    ...[0, 100].reduce(
        (state, offset) =>
            mailReducer(state, {
                type: "page",
                key: KEY,
                offset,
                page: page(run(offset, offset + 100), 250),
            }),
        initialMail(),
    ),
    ...overrides,
});

describe("initialMail", () => {
    it("starts in the inbox, with nothing loaded yet", () => {
        expect(initialMail()).toEqual({
            place: INBOX,
            rows: [],
            ready: false,
            selected: null,
            open: null,
            away: null,
            lost: null,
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

    it("shows once a row that a page brings and that was in another", () => {
        const state = mailReducer(long(), {
            type: "page",
            key: KEY,
            offset: 100,
            page: page(run(99, 199), 251),
        });

        expect(state.rows).toHaveLength(251);
        expect(state.rows[99]).toBeUndefined();
        expect(state.rows[100]?.thread).toBe("t99");
        expect(new Set(threads(state).filter(Boolean)).size).toBe(
            threads(state).filter(Boolean).length,
        );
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

    it("keeps the rows past the first page of a refresh, further down for what came", () => {
        const state = mailReducer(long({ selected: "t150", open: "t150" }), {
            type: "refresh",
            key: KEY,
            page: page(
                [conversation("new", {}, { date: NOW + 1 }), ...run(0, 99)],
                251,
            ),
        });

        expect(state.rows).toHaveLength(251);
        expect(threads(state).slice(98, 102)).toEqual([
            "t97",
            "t98",
            "t99",
            "t100",
        ]);
        expect(state.rows[151]?.thread).toBe("t150");
        expect(state.rows[201]).toBeUndefined();
        expect(state.fresh).toEqual(["new"]);
    });

    it("leaves out of a refresh the rows of the first page that are gone", () => {
        const state = mailReducer(long(), {
            type: "refresh",
            key: KEY,
            page: page([...run(0, 5), ...run(6, 101)], 249),
        });

        expect(state.rows).toHaveLength(249);
        expect(threads(state)).not.toContain("t5");
        expect(threads(state).slice(98, 102)).toEqual([
            "t99",
            "t100",
            "t101",
            "t102",
        ]);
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

    it("shows the row chosen in place of the conversation open, in Split", () => {
        const state = mailReducer(filled({ selected: "a", open: "a" }), {
            type: "select",
            thread: "c",
        });

        expect(currentOf(state, "split")).toBe("c");
        expect(
            mailReducer(filled(), { type: "select", thread: "c" }).open,
        ).toBeNull();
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

    it("steps on from the open conversation past the first page after a refresh", () => {
        const refreshed = mailReducer(
            long({ selected: "t150", open: "t150" }),
            { type: "refresh", key: KEY, page: page(run(0, 100), 250) },
        );

        expect(mailReducer(refreshed, { type: "step", delta: 1 }).open).toBe(
            "t151",
        );
        expect(mailReducer(refreshed, { type: "step", delta: -1 }).open).toBe(
            "t149",
        );
    });

    it("steps on from where a row was when it left the list by itself", () => {
        const gone = mailReducer(filled({ selected: "b", open: "b" }), {
            type: "refresh",
            key: KEY,
            page: page(["a", "c", "d"].map((thread) => conversation(thread))),
        });
        expect(gone.open).toBe("b");

        const next = mailReducer(gone, { type: "step", delta: 1 });
        expect(next.open).toBe("c");
        expect(next.lost).toBeNull();
        expect(mailReducer(gone, { type: "step", delta: -1 }).open).toBe("a");

        // Keep it over another refresh, which knows nothing of it any more
        const again = mailReducer(gone, {
            type: "refresh",
            key: KEY,
            page: page(["a", "c", "d"].map((thread) => conversation(thread))),
        });
        expect(mailReducer(again, { type: "step", delta: 1 }).open).toBe("c");
    });

    it("doesn't step from a conversation opened from outside the list", () => {
        const state = mailReducer(filled({ selected: "c" }), {
            type: "open",
            thread: "x",
        });
        expect(state.away).toBe("x");
        expect(state.selected).toBe("c");

        expect(mailReducer(state, { type: "step", delta: 1 })).toBe(state);
        expect(mailReducer(state, { type: "step", delta: -1 })).toBe(state);
        expect(
            mailReducer(state, { type: "open", thread: "b" }).away,
        ).toBeNull();
    });

    it("goes back from a conversation of outside the list to the row chosen before", () => {
        const open = mailReducer(filled({ selected: "c" }), {
            type: "open",
            thread: "x",
        });

        const closed = mailReducer(open, { type: "open", thread: null });
        expect(closed.selected).toBe("c");
        expect(closed.away).toBeNull();

        // Close it as it leaves too, leaving the chosen row alone
        const left = mailReducer(open, {
            type: "remove",
            threads: ["x"],
            keepOpen: true,
        });
        expect(left.open).toBeNull();
        expect(left.selected).toBe("c");
        expect(threads(left)).toEqual(["a", "b", "c", "d"]);
    });

    it("keeps the place of a row that left by itself as it opens and closes", () => {
        const gone = mailReducer(filled({ selected: "b" }), {
            type: "refresh",
            key: KEY,
            page: page(["a", "c", "d"].map((thread) => conversation(thread))),
        });

        const open = mailReducer(gone, { type: "open", thread: "b" });
        expect(open.away).toBeNull();
        expect(mailReducer(open, { type: "step", delta: 1 }).open).toBe("c");
        const closed = mailReducer(open, { type: "open", thread: null });
        expect(mailReducer(closed, { type: "step", delta: 1 }).selected).toBe(
            "c",
        );
    });

    it("starts from the top when the chosen row isn't in the list, with nothing open", () => {
        const state = filled({ selected: "z" });

        expect(mailReducer(state, { type: "step", delta: 1 }).selected).toBe(
            "a",
        );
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

    it("goes on to the row in the place of one that had left by itself", () => {
        const gone = mailReducer(filled({ selected: "b", open: "b" }), {
            type: "refresh",
            key: KEY,
            page: page(["a", "c", "d"].map((thread) => conversation(thread))),
        });

        const state = mailReducer(gone, {
            type: "remove",
            threads: ["b"],
            keepOpen: true,
        });

        expect(state.open).toBe("c");
        expect(state.selected).toBe("c");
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
