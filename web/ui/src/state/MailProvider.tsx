import {
    createContext,
    useCallback,
    useContext,
    useEffect,
    useLayoutEffect,
    useMemo,
    useReducer,
    useRef,
    useState,
} from "react";
import type { ReactNode } from "react";
import { ApiError, api } from "../api/client";
import type { ConversationView, Folder } from "../api/types";
import { messages } from "../strings/messages";
import {
    PAGE_SIZE,
    currentOf,
    initialMail,
    mailReducer,
    placeKey,
} from "./mail";
import type { MailAction, MailState, Place } from "./mail";
import { hold, move as transition } from "./motion";
import { useNarrow } from "./narrow";
import { usePreferences } from "./PreferencesProvider";
import { useSession } from "./SessionProvider";
import { useToast } from "./ToastProvider";

/**
 * Conversations kept after they were read, so that going back to one is at once.
 */
const KEPT = 40;

/**
 * Rows around the conversation that shows whose pages are asked for ahead,
 * for the next and the previous one to be there.
 */
const AROUND = 10;

/**
 * How long the stream of events that was closed for good waits to be opened
 * again, in milliseconds: this long at first, twice as long each time it
 * fails, and never longer than the longest.
 */
export const EVENTS_RETRY = 2000;
export const EVENTS_LONGEST = 60 * 1000;

type Mailing = {
    state: MailState;
    /**
     * The thread of the conversation that shows: the open one, or in Split
     * the chosen row.
     */
    current: string | null;
    /**
     * The conversation that shows, once it came.
     */
    conversation?: ConversationView;
    /**
     * Goes to a folder, a type or a search.
     */
    go: (place: Place) => void;
    /**
     * Chooses a row, which in Split also shows it.
     */
    select: (thread: string) => void;
    /**
     * Opens a conversation, or closes it back to the list.
     */
    open: (thread: string | null) => void;
    /**
     * Moves to the next or the previous conversation.
     */
    step: (delta: number) => void;
    /**
     * Asks for the rows of the list between two positions, as they come
     * into view, that haven't come or may have changed since.
     */
    need: (from: number, to: number) => void;
    toggleInfo: () => void;
    archive: (thread?: string) => void;
    later: (thread?: string) => void;
    /**
     * Moves to the trash, or deletes for good what is already there.
     */
    trash: (thread?: string) => void;
    toggleRead: (thread?: string) => void;
    toggleStar: (thread?: string) => void;
    /**
     * Brings the older emails of the conversation that shows, before those
     * that show.
     */
    earlier: () => void;
};

/**
 * A conversation as it was read, with the push of the server it was read
 * after, so that one read before the latest push is read again.
 */
type Read = {
    conversation: ConversationView;
    push: number;
};

const MailContext = createContext<Mailing | null>(null);

type Props = {
    children: ReactNode;
};

/**
 * Holds the mailbox: the list of the place, the chosen and the open
 * conversation, and the unread counts. Every change shows at once and is
 * sent to the server after, and put back with a word if it is refused.
 */
export function MailProvider({ children }: Props) {
    const [state, dispatch] = useReducer(mailReducer, undefined, initialMail);
    const [views, setViews] = useState<Record<string, Read>>({});
    const [push, setPush] = useState(0);
    const { view } = usePreferences();
    const narrow = useNarrow();
    const { expire } = useSession();
    const { tell } = useToast();
    const latest = useRef(state);
    const read = useRef(views);
    const flying = useRef(new Set<number>());
    const came = useRef(new Set<number>());
    const refreshes = useRef(0);
    const moves = useRef({ count: 0, open: 0, behind: false });
    const again = useRef(() => {});
    const loading = useRef(new Map<string, number>());
    const pushes = useRef(0);
    const marked = useRef<string | null>(null);
    const shown = narrow && view === "split" ? "list" : view;
    const current = currentOf(state, shown);
    const trash = state.place.folder === "trash";
    const conversation = current
        ? views[viewKey(current, trash)]?.conversation
        : undefined;

    // Know the conversations read as they are drawn, for what is done next
    useLayoutEffect(() => {
        read.current = views;
    });

    /**
     * Changes the state, and its copy at once, so that a key pressed again
     * before the screen is drawn starts from where the last one left it.
     */
    const send = useCallback((action: MailAction) => {
        latest.current = mailReducer(latest.current, action);
        // Let a move draw it in its transition, inside one
        const held = hold(() =>
            dispatch({ type: "draw", state: latest.current }),
        );
        if (!held) dispatch(action);
    }, []);

    /**
     * The thread that shows now, from the copy of the state.
     */
    const showing = useCallback(
        () => currentOf(latest.current, shown),
        [shown],
    );

    /**
     * Handles a refusal of the server: a session that ended goes back to
     * the sign-in, and anything else is told with a word.
     */
    const refused = useCallback(
        (failure: unknown, text?: string) => {
            if (failure instanceof ApiError && failure.status === 401) {
                expire();
                return;
            }
            if (text) tell({ text });
        },
        [expire, tell],
    );

    const recount = useCallback(() => {
        api.counts().then(
            (counts) => send({ type: "counts", counts }),
            (failure) => refused(failure),
        );
    }, [refused, send]);

    /**
     * Keeps as read only the pages whose rows are all there, as rows taken
     * out, put back or brought by another page leave holes in pages that
     * came before, which are then asked for again as they come into view.
     */
    const present = useCallback(() => {
        const { rows } = latest.current;
        for (const offset of came.current) {
            const page = rows.slice(offset, offset + PAGE_SIZE);
            if (page.some((row) => !row)) came.current.delete(offset);
        }
    }, []);

    /**
     * Asks for the first page again, bringing in what changed on the server.
     * The rows past it stay until their pages are read again, as they come
     * into view.
     */
    const refresh = useCallback(() => {
        const { place } = latest.current;
        const visit = flying.current;
        const key = placeKey(place);
        const asOf = moves.current.count;
        api.conversations({
            ...listQuery(place),
            offset: 0,
            limit: PAGE_SIZE,
        }).then(
            (page) => {
                if (flying.current !== visit) return;
                // Leave out an answer that may be from before a move, as it
                // would bring its row back, and ask again once the moves end
                const { count, open } = moves.current;
                if (open || count !== asOf) {
                    moves.current.behind = true;
                    if (!open) again.current();
                    return;
                }
                // Slide new mail in, and draw the rest at once
                const next = mailReducer(latest.current, {
                    type: "refresh",
                    key,
                    page,
                });
                came.current = new Set([0]);
                refreshes.current += 1;
                const change = () => send({ type: "draw", state: next });
                if (!next.fresh.length) return change();
                transition(change, { move: "arrive" });
            },
            (failure) => refused(failure),
        );
    }, [refused, send]);

    // Know how to ask for the list again when an answer was left out for a move
    useLayoutEffect(() => {
        again.current = () => {
            if (!moves.current.behind) return;
            moves.current.behind = false;
            refresh();
        };
    }, [refresh]);

    /**
     * Counts a move from when it shows until the server answers it, as what
     * was asked for in between may tell the list as it was before.
     */
    const follow = useCallback(<T,>(moving: Promise<T>): Promise<T> => {
        moves.current.count += 1;
        moves.current.open += 1;
        const settle = () => {
            moves.current.count += 1;
            moves.current.open -= 1;
            if (!moves.current.open) again.current();
        };
        moving.then(settle, settle);
        return moving;
    }, []);

    /**
     * Asks for a page of the place, unless it is on its way.
     */
    const ask = useCallback(
        (offset: number) => {
            const { place } = latest.current;
            const visit = flying.current;
            const key = placeKey(place);
            const asOf = moves.current.count;
            const since = refreshes.current;
            if (visit.has(offset)) return;
            visit.add(offset);
            api.conversations({
                ...listQuery(place),
                offset,
                limit: PAGE_SIZE,
            }).then(
                (page) => {
                    visit.delete(offset);
                    if (flying.current !== visit) return;
                    const { count, open } = moves.current;
                    const late = open > 0 || count !== asOf;
                    // Show the first rows of a place even when they may be
                    // from before a move, until they are read again
                    if (!late || !latest.current.ready) {
                        send({ type: "page", key, offset, page });
                        present();
                        if (since === refreshes.current) {
                            came.current.add(offset);
                        }
                    }
                    if (!late) return;
                    moves.current.behind = true;
                    if (!open) again.current();
                },
                (failure) => {
                    visit.delete(offset);
                    refused(
                        failure,
                        offset ? undefined : messages.mail.unreachable,
                    );
                },
            );
        },
        [present, refused, send],
    );

    /**
     * Asks for the pages of the rows between two positions that haven't
     * come, or may have changed since they did.
     */
    const need = useCallback(
        (from: number, to: number) => {
            const { rows } = latest.current;
            const first = Math.floor(Math.max(0, from) / PAGE_SIZE) * PAGE_SIZE;
            for (
                let offset = first;
                offset <= to && offset < rows.length;
                offset += PAGE_SIZE
            ) {
                if (!came.current.has(offset)) ask(offset);
            }
        },
        [ask],
    );

    /**
     * Changes the flags of the emails of a conversation as they were read,
     * those of the trash or the others, for one that has no row in the list
     * to tell them.
     */
    const touch = useCallback(
        (
            thread: string,
            change: { seen?: boolean; starred?: boolean },
            from?: Folder,
        ) =>
            setViews((kept) => {
                const next = { ...kept };
                for (const [key, each] of Object.entries(kept)) {
                    if (each.conversation.thread !== thread) continue;
                    next[key] = {
                        ...each,
                        conversation: {
                            ...each.conversation,
                            messages: each.conversation.messages.map(
                                (message) =>
                                    (message.folder === "trash") ===
                                    (from === "trash")
                                        ? { ...message, ...change }
                                        : message,
                            ),
                        },
                    };
                }
                return next;
            }),
        [],
    );

    // Ask for the first page of a place, and the counts, as it is reached
    useEffect(() => {
        flying.current = new Set();
        came.current = new Set();
        ask(0);
        recount();
    }, [state.place, ask, recount]);

    /**
     * Brings in what changed on the server: the first page of the list and
     * the counts, and the conversations read, once they show again.
     */
    const update = useCallback(() => {
        refresh();
        recount();
        // Read again the conversations that show, as where a sent email
        // stands, keeping what shows until they come
        loading.current.clear();
        pushes.current += 1;
        setPush(pushes.current);
    }, [recount, refresh]);

    // Listen to the new email the server pushes, which comes in at the top
    useEffect(() => {
        if (typeof EventSource === "undefined") return;
        let source: EventSource;
        let timer: number;
        let tries = 0;
        let missed = false;
        const listen = () => {
            source = new EventSource("/api/events");
            source.addEventListener("mail", update);
            // Catch up with what was pushed while the stream was away
            source.addEventListener("open", () => {
                if (missed) update();
                missed = true;
                tries = 0;
            });
            // Open it again when it is closed for good, as by an answer other
            // than 200, which the browser doesn't try again by itself. Ask
            // for the counts too, as only they tell that the session ended
            source.addEventListener("error", () => {
                if (source.readyState !== EventSource.CLOSED) return;
                missed = true;
                timer = window.setTimeout(
                    () => {
                        recount();
                        listen();
                    },
                    Math.min(EVENTS_RETRY * 2 ** tries, EVENTS_LONGEST),
                );
                tries += 1;
            });
        };
        listen();
        return () => {
            window.clearTimeout(timer);
            source.close();
        };
    }, [recount, update]);

    // Read ahead of time the conversation that shows, or the chosen one,
    // and its neighbours, so that one opens with its email there
    const anchor = current ?? state.selected;
    useEffect(() => {
        if (!anchor) return;
        const { rows } = latest.current;
        const index = rows.findIndex((row) => row?.thread === anchor);
        const wanted = [
            anchor,
            rows[index + 1]?.thread,
            rows[index - 1]?.thread,
        ];
        for (const thread of wanted) {
            const key = viewKey(thread, trash);
            const kept = views[key];
            if (!thread || (kept && kept.push >= push)) continue;
            if (loading.current.has(key)) continue;
            const asOf = pushes.current;
            loading.current.set(key, asOf);
            const done = () => {
                if (loading.current.get(key) === asOf) {
                    loading.current.delete(key);
                }
            };
            api.conversation(thread, trash).then(
                (conversation) =>
                    setViews((all) => {
                        done();
                        // Drop an answer asked for before a newer one came, as it is late
                        if ((all[key]?.push ?? -1) > asOf) return all;
                        const next = {
                            ...all,
                            [key]: {
                                conversation: along(all[key], conversation),
                                push: asOf,
                            },
                        };
                        const threads = Object.keys(next);
                        for (const old of threads.slice(
                            0,
                            threads.length - KEPT,
                        )) {
                            delete next[old];
                        }
                        return next;
                    }),
                (failure) => {
                    done();
                    refused(failure);
                },
            );
        }
    }, [anchor, trash, views, push, refused]);

    // Read again the page of the conversation that shows, and those around
    // it, which the list doesn't ask for while it is hidden
    useEffect(() => {
        if (!current) return;
        const index = state.rows.findIndex((row) => row?.thread === current);
        if (index >= 0) need(index - AROUND, index + AROUND);
    }, [current, state.rows, need]);

    /**
     * Marks a conversation as read, when it is unread, from its row in the
     * list or else from its emails, telling whether either told.
     */
    const markRead = useCallback(
        (thread: string) => {
            const row = latest.current.rows.find(
                (each) => each?.thread === thread,
            );
            const trashed = latest.current.place.folder === "trash";
            const from = flagged(latest.current, thread);
            const emails =
                read.current[viewKey(thread, trashed)]?.conversation.messages;
            if (!row && !emails) return false;
            const unread = row
                ? row.unread
                : !!emails?.some((message) => !message.seen);
            if (!unread) return true;
            if (row) {
                send({
                    type: "flags",
                    threads: [thread],
                    change: { unread: false },
                });
            }
            touch(thread, { seen: true }, from);
            api.updateConversations([thread], { from, seen: true }).then(
                recount,
                (failure) => refused(failure),
            );
            return true;
        },
        [recount, refused, send, touch],
    );

    // Mark as read whatever conversation comes to show, open or beside the
    // list in Split, once, so that one marked as unread there stays so
    useEffect(() => {
        if (current === marked.current) return;
        if (!current || markRead(current)) marked.current = current;
    }, [current, conversation, state.ready, markRead]);

    const mailing = useMemo<Mailing>(() => {
        const rowOf = (thread: string) =>
            latest.current.rows.find((row) => row?.thread === thread);

        const target = (thread?: string) =>
            thread ?? showing() ?? latest.current.selected;

        /**
         * The emails of a conversation as it was read, for one that has no
         * row in the list.
         */
        const emailsOf = (thread: string) =>
            read.current[
                viewKey(thread, latest.current.place.folder === "trash")
            ]?.conversation.messages ?? [];

        /**
         * Puts back a conversation taken out of the list, where it was, and
         * shows it again where it showed, when the server didn't move it.
         * One that had left the list by itself has nowhere to go back to.
         */
        const putBack = (before: MailState, thread: string) => {
            const index = before.rows.findIndex(
                (row) => row?.thread === thread,
            );
            const row = before.rows[index];
            if (!row && before.away !== thread) return;
            send({
                type: "putBack",
                key: placeKey(before.place),
                rows: row ? [{ index, row }] : [],
                selected: before.selected === thread ? thread : null,
                open: before.open === thread ? thread : null,
            });
            present();
        };

        /**
         * Moves a conversation out of the list, to another folder, with Undo.
         */
        const move = (
            thread: string | undefined,
            folder: Folder,
            text: string,
        ) => {
            const chosen = target(thread);
            if (!chosen) return;
            const before = latest.current;
            // Move one opened from outside the list from every folder
            const from =
                before.place.query || outside(latest.current, chosen)
                    ? undefined
                    : before.place.folder;
            const back = from === folder;
            const to: Folder = back ? "inbox" : folder;
            send({
                type: "remove",
                threads: [chosen],
                keepOpen: shown !== "list",
            });
            present();
            follow(
                api.updateConversations([chosen], { from, folder: to }),
            ).then(
                ({ ids, folders }) => {
                    recount();
                    if (!ids.length) return putBack(before, chosen);
                    tell({
                        text: back ? messages.mail.movedToInbox : text,
                        undo: () => {
                            transition(() => putBack(before, chosen), {
                                move: "leave",
                            });
                            // Send each email back to the folder it was in
                            const groups = new Map<Folder, string[]>();
                            for (const [id, folder] of Object.entries(
                                folders,
                            )) {
                                groups.set(folder, [
                                    ...(groups.get(folder) ?? []),
                                    id,
                                ]);
                            }
                            follow(
                                Promise.all(
                                    [...groups].map(([folder, each]) =>
                                        api.update(each, { folder }),
                                    ),
                                ),
                            ).then(recount, (failure) =>
                                refused(failure, messages.mail.undoFailed),
                            );
                        },
                    });
                },
                (failure) => {
                    putBack(before, chosen);
                    refused(failure, messages.mail.moveFailed);
                },
            );
        };

        /**
         * Changes a flag of a conversation at once, from its row in the list
         * or else from its emails, putting it back if the server refuses it.
         */
        const flag = (
            thread: string | undefined,
            name: "unread" | "starred",
        ) => {
            const chosen = target(thread);
            if (!chosen) return;
            const row = rowOf(chosen);
            const from = flagged(latest.current, chosen);
            const emails = emailsOf(chosen);
            if (!row && !emails.length) return;
            const was = row
                ? row[name]
                : name === "unread"
                  ? emails.some((message) => !message.seen)
                  : emails.some((message) => message.starred);
            const apply = (on: boolean) => {
                if (row) {
                    send({
                        type: "flags",
                        threads: [chosen],
                        change: { [name]: on },
                    });
                }
                touch(
                    chosen,
                    name === "unread" ? { seen: !on } : { starred: on },
                    from,
                );
            };
            apply(!was);
            api.updateConversations(
                [chosen],
                name === "unread"
                    ? { from, seen: was }
                    : { from, starred: !was },
            ).then(
                () => {
                    if (name === "unread") recount();
                },
                (failure) => {
                    apply(was);
                    refused(failure, messages.mail.changeFailed);
                },
            );
        };

        return {
            state,
            current,
            conversation,
            go: (place) => send({ type: "place", place }),
            select: (thread) => send({ type: "select", thread }),
            open: (thread) => send({ type: "open", thread }),
            step: (delta) => send({ type: "step", delta }),
            need,
            toggleInfo: () => send({ type: "info", on: !latest.current.info }),
            archive: (thread) =>
                move(thread, "archive", messages.mail.archived),
            later: (thread) =>
                move(thread, "later", messages.mail.savedForLater),
            trash: (thread) => {
                const chosen = target(thread);
                if (!chosen) return;
                // Delete for good only what the trash lists
                if (
                    latest.current.place.folder !== "trash" ||
                    latest.current.place.query ||
                    outside(latest.current, chosen)
                ) {
                    return move(chosen, "trash", messages.mail.trashed);
                }
                const before = latest.current;
                send({
                    type: "remove",
                    threads: [chosen],
                    keepOpen: shown !== "list",
                });
                present();
                follow(api.removeConversations([chosen])).then(
                    ({ deleted }) => {
                        recount();
                        if (!deleted) return putBack(before, chosen);
                        tell({ text: messages.mail.deleted });
                    },
                    (failure) => {
                        putBack(before, chosen);
                        refused(failure, messages.mail.deleteFailed);
                    },
                );
            },
            toggleRead: (thread) => flag(thread, "unread"),
            toggleStar: (thread) => flag(thread, "starred"),
            earlier: () => {
                const thread = showing();
                if (!thread) return;
                const trashed = latest.current.place.folder === "trash";
                const key = viewKey(thread, trashed);
                const shownNow = read.current[key]?.conversation;
                const oldest = shownNow?.messages[0];
                const asking = `${key}<`;
                if (!shownNow?.earlier || !oldest) return;
                if (loading.current.has(asking)) return;
                loading.current.set(asking, pushes.current);
                api.conversation(thread, trashed, oldest.id).then(
                    (older) =>
                        setViews((all) => {
                            loading.current.delete(asking);
                            const kept = all[key];
                            if (
                                kept?.conversation.messages[0]?.id !== oldest.id
                            )
                                return all;
                            return {
                                ...all,
                                [key]: {
                                    ...kept,
                                    conversation: {
                                        ...kept.conversation,
                                        messages: [
                                            ...older.messages,
                                            ...kept.conversation.messages,
                                        ],
                                        earlier: older.earlier,
                                    },
                                },
                            };
                        }),
                    (failure) => {
                        loading.current.delete(asking);
                        refused(failure, messages.mail.unreachable);
                    },
                );
            },
        };
    }, [
        state,
        current,
        conversation,
        shown,
        showing,
        send,
        present,
        follow,
        need,
        touch,
        recount,
        refused,
        tell,
    ]);

    return <MailContext value={mailing}>{children}</MailContext>;
}

/**
 * Tells whether a conversation was opened from outside the list, whose
 * emails may be in any folder.
 */
const outside = ({ rows, away }: MailState, thread: string) =>
    away === thread && !rows.some((row) => row?.thread === thread);

/**
 * The folder whose emails a flag changes: the trash, for a conversation it
 * lists, and otherwise none, which stands for every other folder.
 */
const flagged = (state: MailState, thread: string) =>
    state.place.folder === "trash" &&
    !state.place.query &&
    !outside(state, thread)
        ? "trash"
        : undefined;

/**
 * Names a conversation as it was read, from the trash or not, which shows
 * different emails of it.
 */
const viewKey = (thread: string | undefined, trash: boolean) =>
    `${trash ? "trash|" : ""}${thread}`;

/**
 * Keeps the older emails brought before a conversation read again, which
 * only comes with its newest.
 */
function along(
    kept: Read | undefined,
    fresh: ConversationView,
): ConversationView {
    const first = fresh.messages[0];
    const index = first
        ? (kept?.conversation.messages.findIndex(
              (message) => message.id === first.id,
          ) ?? -1)
        : -1;
    if (!kept || index <= 0) return fresh;
    return {
        ...fresh,
        messages: [
            ...kept.conversation.messages.slice(0, index),
            ...fresh.messages,
        ],
        earlier: Math.max(0, fresh.earlier - index),
    };
}

/**
 * What the server is asked for a place.
 */
function listQuery(place: Place) {
    return place.query
        ? { q: place.query }
        : { folder: place.folder, kind: place.kind };
}

/**
 * The mailbox, and the ways to move through it and change it.
 */
export function useMail(): Mailing {
    const mailing = useContext(MailContext);
    if (!mailing) {
        throw new Error("useMail must be used inside a MailProvider.");
    }
    return mailing;
}
