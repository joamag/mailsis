import {
    createContext,
    useCallback,
    useContext,
    useEffect,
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
     * Asks for the rows of the list between two positions, as they come into view.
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
    const [views, setViews] = useState<Record<string, ConversationView>>({});
    const { view } = usePreferences();
    const narrow = useNarrow();
    const { signOut } = useSession();
    const { tell } = useToast();
    const latest = useRef(state);
    const asked = useRef(new Set<string>());
    const loading = useRef(new Set<string>());
    const shown = narrow && view === "split" ? "list" : view;
    const current = currentOf(state, shown);

    /**
     * Changes the state, and its copy at once, so that a key pressed again
     * before the screen is drawn starts from where the last one left it.
     */
    const send = useCallback((action: MailAction) => {
        latest.current = mailReducer(latest.current, action);
        // Inside a move, the screen draws it in its transition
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
     * Handles a refusal of the server: a session that ended signs out, and
     * anything else is told with a word.
     */
    const refused = useCallback(
        (failure: unknown, text?: string) => {
            if (failure instanceof ApiError && failure.status === 401) {
                signOut();
                return;
            }
            if (text) tell({ text });
        },
        [signOut, tell],
    );

    const recount = useCallback(() => {
        api.counts().then(
            (counts) => send({ type: "counts", counts }),
            (failure) => refused(failure),
        );
    }, [refused, send]);

    // The first page of a place, and the counts, as it is reached
    useEffect(() => {
        const key = placeKey(state.place);
        asked.current = new Set([`${key}@0`]);
        api.conversations({
            ...listQuery(state.place),
            offset: 0,
            limit: PAGE_SIZE,
        }).then(
            (page) => send({ type: "page", key, offset: 0, page }),
            (failure) => refused(failure, messages.mail.unreachable),
        );
        recount();
    }, [state.place, recount, refused, send]);

    // New email is pushed by the server, and comes in at the top
    useEffect(() => {
        if (typeof EventSource === "undefined") return;
        const source = new EventSource("/api/events");
        source.addEventListener("mail", () => {
            const place = latest.current.place;
            const key = placeKey(place);
            api.conversations({
                ...listQuery(place),
                offset: 0,
                limit: PAGE_SIZE,
            }).then(
                (page) => {
                    // New mail slides in, and the rest is drawn at once
                    const next = mailReducer(latest.current, {
                        type: "refresh",
                        key,
                        page,
                    });
                    const change = () => send({ type: "draw", state: next });
                    if (!next.fresh.length) return change();
                    transition(change, { move: "arrive" });
                },
                (failure) => refused(failure),
            );
            recount();
            // A conversation may have changed, as where a sent email stands
            loading.current.clear();
            setViews({});
        });
        return () => source.close();
    }, [recount, refused, send]);

    // The conversation that shows, or the chosen one, and its neighbours,
    // are read ahead of time, so that one opens with its email there
    const anchor = current ?? state.selected;
    useEffect(() => {
        if (!anchor) return;
        const { rows, place } = latest.current;
        const trash = place.folder === "trash";
        const index = rows.findIndex((row) => row?.thread === anchor);
        const wanted = [
            anchor,
            rows[index + 1]?.thread,
            rows[index - 1]?.thread,
        ];
        for (const thread of wanted) {
            const key = viewKey(thread, trash);
            if (!thread || views[key] || loading.current.has(key)) continue;
            loading.current.add(key);
            api.conversation(thread, trash).then(
                (conversation) =>
                    setViews((kept) => {
                        loading.current.delete(key);
                        const next = { ...kept, [key]: conversation };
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
                    loading.current.delete(key);
                    refused(failure);
                },
            );
        }
    }, [anchor, views, refused]);

    /**
     * Marks a conversation as read, when it is unread.
     */
    const markRead = useCallback(
        (thread: string) => {
            const row = latest.current.rows.find(
                (each) => each?.thread === thread,
            );
            if (!row?.unread) return;
            send({
                type: "flags",
                threads: [thread],
                change: { unread: false },
            });
            api.updateConversations([thread], { seen: true }).then(
                recount,
                (failure) => refused(failure),
            );
        },
        [recount, refused, send],
    );

    // Whatever conversation shows, open or beside the list in Split, is read
    useEffect(() => {
        if (current) markRead(current);
    }, [current, state.ready, markRead]);

    const mailing = useMemo<Mailing>(() => {
        const rowOf = (thread: string) =>
            latest.current.rows.find((row) => row?.thread === thread);

        const target = (thread?: string) =>
            thread ?? showing() ?? latest.current.selected;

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
            const from = before.place.query ? undefined : before.place.folder;
            const original = from ?? rowOf(chosen)?.latest.folder ?? "inbox";
            const back = from === folder;
            const to: Folder = back ? "inbox" : folder;
            send({
                type: "remove",
                threads: [chosen],
                keepOpen: shown !== "list",
            });
            api.updateConversations([chosen], { from, folder: to }).then(
                ({ ids }) => {
                    recount();
                    tell({
                        text: back ? messages.mail.movedToInbox : text,
                        undo: () => {
                            transition(
                                () => send({ type: "restore", state: before }),
                                { move: "leave" },
                            );
                            api.update(ids, { folder: original }).then(
                                recount,
                                (failure) =>
                                    refused(failure, messages.mail.undoFailed),
                            );
                        },
                    });
                },
                (failure) => {
                    send({ type: "restore", state: before });
                    refused(failure, messages.mail.moveFailed);
                },
            );
        };

        return {
            state,
            current,
            conversation: current
                ? views[viewKey(current, state.place.folder === "trash")]
                : undefined,
            go: (place) => send({ type: "place", place }),
            select: (thread) => send({ type: "select", thread }),
            open: (thread) => send({ type: "open", thread }),
            step: (delta) => send({ type: "step", delta }),
            need: (from, to) => {
                const { place, rows } = latest.current;
                const key = placeKey(place);
                const first =
                    Math.floor(Math.max(0, from) / PAGE_SIZE) * PAGE_SIZE;
                for (
                    let offset = first;
                    offset <= to && offset < rows.length;
                    offset += PAGE_SIZE
                ) {
                    const name = `${key}@${offset}`;
                    if (asked.current.has(name)) continue;
                    const missing = rows
                        .slice(offset, offset + PAGE_SIZE)
                        .some((row) => !row);
                    if (!missing && rows.length >= offset + PAGE_SIZE) continue;
                    asked.current.add(name);
                    api.conversations({
                        ...listQuery(place),
                        offset,
                        limit: PAGE_SIZE,
                    }).then(
                        (page) => send({ type: "page", key, offset, page }),
                        (failure) => {
                            asked.current.delete(name);
                            refused(failure);
                        },
                    );
                }
            },
            toggleInfo: () => send({ type: "info", on: !latest.current.info }),
            archive: (thread) =>
                move(thread, "archive", messages.mail.archived),
            later: (thread) =>
                move(thread, "later", messages.mail.savedForLater),
            trash: (thread) => {
                const chosen = target(thread);
                if (!chosen) return;
                if (
                    latest.current.place.folder !== "trash" ||
                    latest.current.place.query
                ) {
                    return move(chosen, "trash", messages.mail.trashed);
                }
                const before = latest.current;
                send({
                    type: "remove",
                    threads: [chosen],
                    keepOpen: shown !== "list",
                });
                api.removeConversations([chosen]).then(
                    () => {
                        recount();
                        tell({ text: messages.mail.deleted });
                    },
                    (failure) => {
                        send({ type: "restore", state: before });
                        refused(failure, messages.mail.deleteFailed);
                    },
                );
            },
            toggleRead: (thread) => {
                const chosen = target(thread);
                const row = chosen ? rowOf(chosen) : undefined;
                if (!chosen || !row) return;
                const unread = !row.unread;
                send({
                    type: "flags",
                    threads: [chosen],
                    change: { unread },
                });
                api.updateConversations([chosen], { seen: !unread }).then(
                    recount,
                    (failure) => {
                        send({
                            type: "flags",
                            threads: [chosen],
                            change: { unread: row.unread },
                        });
                        refused(failure, messages.mail.changeFailed);
                    },
                );
            },
            toggleStar: (thread) => {
                const chosen = target(thread);
                const row = chosen ? rowOf(chosen) : undefined;
                if (!chosen || !row) return;
                const starred = !row.starred;
                send({
                    type: "flags",
                    threads: [chosen],
                    change: { starred },
                });
                api.updateConversations([chosen], { starred }).then(
                    undefined,
                    (failure) => {
                        send({
                            type: "flags",
                            threads: [chosen],
                            change: { starred: row.starred },
                        });
                        refused(failure, messages.mail.changeFailed);
                    },
                );
            },
        };
    }, [state, current, views, shown, showing, send, recount, refused, tell]);

    return <MailContext value={mailing}>{children}</MailContext>;
}

/**
 * Names a conversation as it was read, from the trash or not, which shows
 * different emails of it.
 */
const viewKey = (thread: string | undefined, trash: boolean) =>
    `${trash ? "trash|" : ""}${thread}`;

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
