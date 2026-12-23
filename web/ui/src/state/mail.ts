import type {
    Conversation,
    ConversationPage,
    Folder,
    Kind,
    UnreadCounts,
} from "../api/types";

/**
 * The folders, in the order they are offered.
 */
export const FOLDERS: Folder[] = ["inbox", "later", "sent", "archive", "trash"];

/**
 * The types of the inbox, in the order they are offered.
 */
export const KINDS: Kind[] = ["people", "receipts", "alerts", "reading"];

/**
 * The icon of each folder.
 */
export const FOLDER_ICONS = {
    inbox: "inbox",
    later: "later",
    sent: "sent",
    archive: "archive",
    trash: "trash",
} as const;

/**
 * Where the user is: a folder, a type of the inbox, or a search of every folder.
 */
export type Place = {
    folder: Folder;
    kind?: Kind;
    query: string;
};

/**
 * The mailbox as the interface holds it. There is one list, one selected
 * row and one open conversation: the views only decide where they stand.
 */
export type MailState = {
    place: Place;
    /**
     * The conversations of the place, by position, with holes where a page
     * hasn't come yet, so that a list of any length can be scrolled.
     */
    rows: (Conversation | undefined)[];
    /**
     * Whether the first page of the place has come.
     */
    ready: boolean;
    /**
     * The thread of the chosen row.
     */
    selected: string | null;
    /**
     * The thread of the conversation open over the list, in List and Focus.
     */
    open: string | null;
    /**
     * The thread opened from outside the list, as from the command box,
     * which isn't of the place, or has no row in it yet.
     */
    away: string | null;
    /**
     * Where the row of the chosen or open conversation was when it left the
     * list by itself, as when another client moved it, for the next and the
     * previous one to be told from there.
     */
    lost: number | null;
    /**
     * Whether the delivery details of the open conversation show.
     */
    info: boolean;
    counts: UnreadCounts;
    /**
     * Threads that just came in, which slide in.
     */
    fresh: string[];
};

/**
 * Conversations of the list in each page asked of the server.
 */
export const PAGE_SIZE = 100;

export const INBOX: Place = { folder: "inbox", query: "" };

export function initialMail(): MailState {
    return {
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
    };
}

/**
 * Names a place, so that pages asked for another one are told apart.
 */
export const placeKey = (place: Place) =>
    `${place.folder}|${place.kind ?? ""}|${place.query}`;

/**
 * A change to the flags of conversations, as the list shows them.
 */
export type FlagChange = {
    unread?: boolean;
    starred?: boolean;
};

export type MailAction =
    | { type: "place"; place: Place }
    | { type: "page"; key: string; offset: number; page: ConversationPage }
    | { type: "refresh"; key: string; page: ConversationPage }
    | { type: "select"; thread: string | null }
    | { type: "step"; delta: number }
    | { type: "open"; thread: string | null }
    | { type: "info"; on: boolean }
    | { type: "counts"; counts: UnreadCounts }
    | { type: "flags"; threads: string[]; change: FlagChange }
    | { type: "remove"; threads: string[]; keepOpen: boolean }
    | {
          type: "putBack";
          key: string;
          rows: { index: number; row: Conversation }[];
          selected: string | null;
          open: string | null;
      }
    | { type: "draw"; state: MailState };

/**
 * The thread of the conversation that shows: the open one, or in Split the chosen row.
 */
export const currentOf = (state: MailState, view: "list" | "split" | "focus") =>
    state.open ?? (view === "split" ? state.selected : null);

/**
 * Returns the thread next to a row, the one below it or else the one above,
 * which takes its place when it leaves the list.
 */
export function neighbourOf(
    rows: (Conversation | undefined)[],
    thread: string,
): string | null {
    const index = rows.findIndex((row) => row?.thread === thread);
    if (index < 0) return null;
    return rows[index + 1]?.thread ?? rows[index - 1]?.thread ?? null;
}

/**
 * Returns where the chosen or open conversation was in the rows, when the
 * new ones don't have it, and none when they do.
 */
function lostOf(
    state: MailState,
    rows: (Conversation | undefined)[],
): number | null {
    const thread = state.open ?? state.selected;
    const at = (list: typeof rows) =>
        list.findIndex((row) => row?.thread === thread);
    if (!thread || at(rows) >= 0) return null;
    const index = at(state.rows);
    return index >= 0 ? index : state.lost;
}

/**
 * Returns the rows with a refreshed first page over them. The rows past it
 * stay, further down when others came before them, until their pages are
 * read again, and those that would be in the first page and aren't are gone.
 */
function refreshed(
    rows: (Conversation | undefined)[],
    { conversations, total }: ConversationPage,
): (Conversation | undefined)[] {
    const first = new Set(conversations.map((each) => each.thread));
    const last = conversations.at(-1)?.latest.date ?? 0;
    const rest = rows.filter(
        (row) => !row || (!first.has(row.thread) && row.latest.date <= last),
    );
    return Array.from({ length: total }, (_, index) =>
        index < conversations.length
            ? conversations[index]
            : rest[index - conversations.length],
    );
}

/**
 * The rules of the mailbox.
 */
export function mailReducer(state: MailState, action: MailAction): MailState {
    switch (action.type) {
        case "place":
            return {
                ...state,
                place: action.place,
                rows: [],
                ready: false,
                selected: null,
                open: null,
                away: null,
                lost: null,
                info: false,
                fresh: [],
            };
        case "page": {
            if (action.key !== placeKey(state.place)) return state;
            const came = new Set(
                action.page.conversations.map((each) => each.thread),
            );
            // Make the rows that haven't come real empty values, never holes,
            // which some() and filter() would skip, and leave out of the
            // others those the page brings, as each shows once
            const rows = Array.from(
                { length: action.page.total },
                (_, index) => {
                    const row = state.rows[index];
                    return row && came.has(row.thread) ? undefined : row;
                },
            );
            action.page.conversations.forEach((conversation, index) => {
                if (action.offset + index < rows.length) {
                    rows[action.offset + index] = conversation;
                }
            });
            const first = !state.ready && action.offset === 0;
            return {
                ...state,
                rows,
                lost: lostOf(state, rows),
                ready: state.ready || action.offset === 0,
                selected:
                    first && !state.selected
                        ? (rows[0]?.thread ?? null)
                        : state.selected,
            };
        }
        case "refresh": {
            if (action.key !== placeKey(state.place)) return state;
            const known = new Set(state.rows.map((row) => row?.thread));
            const rows = refreshed(state.rows, action.page);
            return {
                ...state,
                rows,
                lost: lostOf(state, rows),
                ready: true,
                selected: state.selected ?? rows[0]?.thread ?? null,
                // Take nothing for new before the first page came
                fresh: state.ready
                    ? action.page.conversations
                          .filter(
                              (conversation) => !known.has(conversation.thread),
                          )
                          .map((conversation) => conversation.thread)
                    : [],
            };
        }
        case "select":
            return {
                ...state,
                selected: action.thread,
                open: state.open && action.thread,
                away: null,
                lost: null,
                info: action.thread === state.selected ? state.info : false,
                fresh: [],
            };
        case "step": {
            // Move the open conversation on, or else the chosen row, and one
            // that left the list from where it was
            const from = state.open ?? state.selected;
            let index = state.rows.findIndex((row) => row?.thread === from);
            if (index < 0 && state.lost !== null) {
                index = state.lost - (action.delta > 0 ? 1 : 0);
            } else if (index < 0 && state.open) {
                return state;
            }
            const next =
                state.rows[
                    Math.max(
                        0,
                        Math.min(state.rows.length - 1, index + action.delta),
                    )
                ];
            if (!next || next.thread === from) return state;
            return {
                ...state,
                selected: next.thread,
                open: state.open ? next.thread : null,
                away: null,
                lost: null,
                info: false,
                fresh: [],
            };
        }
        case "open": {
            // Keep the chosen row under a conversation from outside the list
            const known =
                (state.lost !== null && action.thread === state.selected) ||
                state.rows.some((row) => row?.thread === action.thread);
            return {
                ...state,
                open: action.thread,
                away: known ? null : action.thread,
                lost:
                    known && action.thread !== state.selected
                        ? null
                        : state.lost,
                selected: (known && action.thread) || state.selected,
                info: action.thread === state.open ? state.info : false,
                fresh: [],
            };
        }
        case "info":
            return { ...state, info: action.on };
        case "counts":
            return { ...state, counts: action.counts };
        case "flags": {
            const threads = new Set(action.threads);
            return {
                ...state,
                rows: state.rows.map((row) =>
                    row && threads.has(row.thread)
                        ? {
                              ...row,
                              unread: action.change.unread ?? row.unread,
                              starred: action.change.starred ?? row.starred,
                          }
                        : row,
                ),
            };
        }
        case "remove": {
            const threads = new Set(action.threads);
            const moving = [state.selected, state.open].some(
                (thread) => thread && threads.has(thread),
            );
            let next = state.selected;
            if (state.selected && threads.has(state.selected)) {
                // Put the row below in the place of the one that leaves, or else the one above
                const rest = state.rows.filter(
                    (row) =>
                        !row ||
                        !threads.has(row.thread) ||
                        row.thread === state.selected,
                );
                next = neighbourOf(rest, state.selected);
                if (!next && state.lost !== null) {
                    next =
                        rest[state.lost]?.thread ??
                        rest[state.lost - 1]?.thread ??
                        null;
                }
            }
            return {
                ...state,
                rows: state.rows.filter(
                    (row) => !row || !threads.has(row.thread),
                ),
                selected: next,
                open:
                    state.open && threads.has(state.open)
                        ? action.keepOpen && state.open !== state.away
                            ? next
                            : null
                        : state.open,
                lost: moving ? null : state.lost,
                info: moving ? false : state.info,
                fresh: [],
            };
        }
        case "putBack": {
            // Bring back only the rows that left, where they were, leaving
            // alone what changed since
            if (action.key !== placeKey(state.place)) return state;
            const rows = [...state.rows];
            for (const { index, row } of action.rows) {
                if (rows.some((each) => each?.thread === row.thread)) continue;
                rows.splice(Math.min(index, rows.length), 0, row);
            }
            return {
                ...state,
                rows,
                selected: action.selected ?? state.selected,
                open: action.open ?? state.open,
                fresh: [],
            };
        }
        case "draw":
            // Catch the screen up with the copy kept as the state changed
            return action.state;
    }
}
