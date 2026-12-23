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
import type { ConversationView, Upload } from "../api/types";
import { messages } from "../strings/messages";
import {
    bodyOf,
    busy,
    docked,
    draftOf,
    draftReducer,
    emptyDraft,
    initialDraft,
    recipientsOf,
    replyDraft,
    valid,
} from "./draft";
import type {
    Draft,
    DraftAction,
    DraftState,
    Mode,
    WindowState,
} from "./draft";
import { useMail } from "./MailProvider";
import { hold } from "./motion";
import { useSession } from "./SessionProvider";
import { TOAST_TIME, useToast } from "./ToastProvider";

/**
 * How long the draft rests before it is saved, in milliseconds.
 */
export const SAVE_REST = 700;

/**
 * How long a draft that couldn't be saved waits to be saved again, in milliseconds.
 */
export const SAVE_RETRY = 5000;

/**
 * How long the files of a discarded draft are kept, in milliseconds, a
 * little longer than its Undo shows.
 */
export const UNDO_REST = TOAST_TIME + 1000;

/**
 * How long a sent reply shows in its conversation before the server has it,
 * in milliseconds, after which the conversation tells it itself.
 */
export const PENDING_TIME = 30 * 1000;

/**
 * A reply just sent, shown in its conversation at once.
 */
export type Pending = {
    id: string;
    thread?: string;
    body: string;
    date: number;
};

type Drafting = {
    state: DraftState;
    pending: Pending[];
    /**
     * Counts the emails sent and taken back, by Undo or by the server, so
     * that the balloon carrying one comes back at once.
     */
    recalled: number;
    /**
     * Starts a new email in the compose window, or brings back the draft
     * that has text, as there is one draft at a time.
     */
    compose: (fields?: Partial<Draft>) => void;
    /**
     * Answers a conversation in place, keeping what was written when only
     * the mode changes.
     */
    reply: (mode: Mode, conversation: ConversationView) => void;
    change: (change: Partial<Draft>) => void;
    fold: (folded: boolean) => void;
    setWindow: (window: WindowState) => void;
    /**
     * Moves the reply written in place into the compose window.
     */
    pop: () => void;
    discard: () => void;
    /**
     * Sends the draft, telling whether it went.
     */
    send: () => boolean;
    attach: (files: File[]) => void;
    detach: (id: string) => void;
};

const DraftContext = createContext<Drafting | null>(null);

type Props = {
    children: ReactNode;
};

/**
 * Names who an email went to, as a toast says it: "Tomás Reis and 2 more".
 */
export const whomOf = (draft: Draft) => {
    const all = Object.values(recipientsOf(draft)).flat();
    const first = (all[0] ?? "")
        .replace(/\s*<.*$/, "")
        .replace(/"/g, "")
        .trim();
    return messages.compose.whom(first, all.length - 1);
};

/**
 * Holds the one draft, kept on the server as it is typed, and sends it.
 */
export function DraftProvider({ children }: Props) {
    const [state, dispatch] = useReducer(draftReducer, undefined, initialDraft);
    const [pending, setPending] = useState<Pending[]>([]);
    const [recalled, setRecalled] = useState(0);
    const [failures, setFailures] = useState(0);
    const [dropped, setDropped] = useState(0);
    const { user, expire, hold: keep, take } = useSession();
    const { current } = useMail();
    const { tell } = useToast();
    const latest = useRef(state);
    const loaded = useRef(false);
    const saved = useRef("null");
    const saving = useRef<Promise<unknown>>(undefined);
    const saves = useRef(0);
    const sending = useRef(0);
    const discarded = useRef<{ before: DraftState; timer: number }>(undefined);
    const where = useRef(current);
    const named = useRef(0);
    const uploading = useRef(new Map<string, number>());

    /**
     * Names a new draft.
     */
    const name = useCallback(() => {
        named.current += 1;
        return `draft-${named.current}`;
    }, []);

    /**
     * Changes the draft, and its copy at once, for what is done next, kept
     * with the session too until the server has it.
     */
    const send = useCallback(
        (action: DraftAction) => {
            latest.current = draftReducer(latest.current, action);
            keep(latest.current.draft && latest.current);
            // Let a move draw it in its transition, inside one
            const held = hold(() =>
                dispatch({ type: "restore", state: latest.current }),
            );
            if (!held) dispatch(action);
        },
        [keep],
    );

    /**
     * Goes to the sign-in when a refusal tells that the session ended, which
     * keeps the draft for its user, telling whether it did.
     */
    const ended = useCallback(
        (failure: unknown) => {
            if (!(failure instanceof ApiError) || failure.status !== 401) {
                return false;
            }
            expire();
            return true;
        },
        [expire],
    );

    /**
     * Lets go of the files of the draft discarded last, which nothing
     * brings back any more.
     */
    const release = useCallback(() => {
        const gone = discarded.current;
        if (!gone) return;
        discarded.current = undefined;
        window.clearTimeout(gone.timer);
        for (const upload of gone.before.draft?.uploads ?? []) letGo(upload);
    }, []);

    // Let go of them too as the page closes, unless it may come back as it
    // is, and as the mailbox is left
    useEffect(() => {
        const close = (event: PageTransitionEvent) => {
            if (!event.persisted) release();
        };
        window.addEventListener("pagehide", close);
        return () => {
            window.removeEventListener("pagehide", close);
            release();
        };
    }, [release]);

    // Bring back the draft being written as the session ended, or the one
    // kept on the server, minimised, as the app opens
    useEffect(() => {
        const writing = take() as DraftState | undefined;
        if (writing?.draft) {
            loaded.current = true;
            // Save it, whatever the server has
            saved.current = "";
            send({
                type: "restore",
                state: { ...writing, draft: { ...writing.draft, id: name() } },
            });
            return;
        }
        api.draft().then(
            ({ draft }) => {
                loaded.current = true;
                const kept = draftOf(draft);
                // Keep a draft started while it was asked for
                if (!kept || latest.current.draft) return;
                const restored = { ...docked(kept), id: name() };
                saved.current = JSON.stringify(restored);
                send({
                    type: "restore",
                    state: { draft: restored, window: "small", invalid: false },
                });
            },
            () => {
                loaded.current = true;
            },
        );
    }, [name, send, take]);

    // Keep the draft on the server once the typing rests, and try again a
    // while after a save failed, telling it once
    useEffect(() => {
        if (!loaded.current) return;
        // Leave to the server the draft on its way to be sent
        if (!state.draft && sending.current) return;
        const data = JSON.stringify(state.draft ?? null);
        if (data === saved.current) return keep();
        const timer = window.setTimeout(
            () => {
                const save = state.draft
                    ? api.saveDraft(state.draft)
                    : api.dropDraft();
                saves.current += 1;
                saving.current = save;
                save.then(
                    () => {
                        if (saving.current === save) saving.current = undefined;
                        saved.current = data;
                        // Keep only what was written since
                        const now = latest.current.draft ?? null;
                        if (JSON.stringify(now) === data) keep();
                        setFailures(0);
                    },
                    (failure) => {
                        if (saving.current === save) saving.current = undefined;
                        if (ended(failure)) return;
                        if (!failures)
                            tell({ text: messages.compose.notSaved });
                        setFailures((count) => count + 1);
                    },
                );
            },
            failures ? SAVE_RETRY : SAVE_REST,
        );
        return () => window.clearTimeout(timer);
    }, [state.draft, failures, dropped, ended, keep, tell]);

    // Take a reply out of the box when another email shows, as it belongs to its own
    useEffect(() => {
        where.current = current;
        send({ type: "leave", thread: current });
    }, [current, send]);

    // Drop a reply shown at once when the server has it
    useEffect(() => {
        if (!pending.length) return;
        const timer = window.setTimeout(
            () =>
                setPending((kept) =>
                    kept.filter(
                        (each) => Date.now() - each.date < PENDING_TIME,
                    ),
                ),
            PENDING_TIME,
        );
        return () => window.clearTimeout(timer);
    }, [pending]);

    const drafting = useMemo<Drafting>(() => {
        /**
         * Brings back the draft that has text, telling to send or discard it first.
         */
        const held = () => {
            tell({ text: messages.compose.held });
            const draft = latest.current.draft;
            if (draft?.inline) send({ type: "fold", folded: false });
            else send({ type: "window", window: "open" });
        };

        /**
         * Brings back a draft as it was, unless another has text by now: a
         * reply whose email no longer shows comes back minimised.
         */
        const restore = (before: DraftState) => {
            if (busy(latest.current.draft)) return false;
            send({ type: "restore", state: before });
            send({ type: "leave", thread: where.current });
            return true;
        };

        return {
            state,
            pending,
            recalled,
            compose: (fields) => {
                const draft = latest.current.draft;
                if (!fields && draft) {
                    if (draft.inline) send({ type: "fold", folded: false });
                    else send({ type: "window", window: "open" });
                    return;
                }
                if (busy(draft)) return held();
                send({
                    type: "compose",
                    draft: emptyDraft({ ...fields, id: name() }),
                });
            },
            reply: (mode, conversation) => {
                const draft = latest.current.draft;
                const here =
                    draft?.inline && draft.thread === conversation.thread;
                if (busy(draft) && !here) return held();
                send({
                    type: "reply",
                    draft: {
                        ...replyDraft(
                            mode,
                            conversation,
                            user?.address ?? "",
                            Date.now(),
                            here ? draft : undefined,
                        ),
                        id: here ? draft.id : name(),
                    },
                });
            },
            change: (change) => send({ type: "change", change }),
            fold: (folded) => send({ type: "fold", folded }),
            setWindow: (window) => send({ type: "window", window }),
            pop: () => send({ type: "pop" }),
            discard: () => {
                const before = latest.current;
                if (!before.draft) return;
                send({ type: "drop" });
                if (!busy(before.draft)) return;
                release();
                // Keep its files for as long as Undo may bring it back
                const gone = {
                    before,
                    timer: window.setTimeout(release, UNDO_REST),
                };
                discarded.current = gone;
                tell({
                    text: messages.compose.discarded,
                    undo: () => {
                        if (!restore(gone.before)) return held();
                        window.clearTimeout(gone.timer);
                        discarded.current = undefined;
                    },
                });
            },
            send: () => {
                const before = latest.current;
                const draft = before.draft;
                if (!draft) return false;
                if (draft.inline && draft.folded) {
                    send({ type: "fold", folded: false });
                    return false;
                }
                // Wait for the files still on their way, which would be left out
                if (draft.id && uploading.current.has(draft.id)) {
                    tell({ text: messages.compose.uploading });
                    return false;
                }
                const copies = [draft.cc, draft.bcc].filter((each) =>
                    each.trim(),
                );
                if (!valid(draft.to) || !copies.every(valid)) {
                    send({ type: "invalid", invalid: true });
                    if (before.window === "small" && !draft.inline)
                        send({ type: "window", window: "open" });
                    return false;
                }
                const body = bodyOf(draft);
                // Show a reply in its conversation at once
                const shown: Pending | undefined =
                    draft.replyTo && draft.thread
                        ? {
                              id: `pending-${Date.now()}`,
                              thread: draft.thread,
                              body,
                              date: Date.now(),
                          }
                        : undefined;
                sending.current += 1;
                send({ type: "drop" });
                if (shown) setPending((kept) => [...kept, shown]);
                const go = () =>
                    api.send({
                        ...recipientsOf(draft),
                        subject: draft.subject,
                        body,
                        reply_to: draft.replyTo,
                        forward: draft.forward,
                        uploads: draft.uploads.map((upload) => upload.id),
                    });
                const asOf = saves.current;
                // Let a save on its way end first, as it would bring back on
                // the server the draft that sending it drops there
                const gone = saving.current
                    ? saving.current.then(go, go)
                    : go();
                gone.then(
                    ({ id, wait }) => {
                        sending.current -= 1;
                        // Know that the server dropped its draft, and maybe
                        // one saved meanwhile, which is then saved again
                        saved.current = saves.current === asOf ? "null" : "";
                        setDropped((count) => count + 1);
                        setPending((kept) =>
                            kept.map((each) =>
                                each === shown ? { ...each, id } : each,
                            ),
                        );
                        // Offer Undo for as long as the server holds the email, by its clock
                        const left = wait;
                        const text = messages.compose.sent(whomOf(draft));
                        if (left <= 0) return tell({ text });
                        tell({
                            text,
                            time: left,
                            undo: () => {
                                // Never lose the draft being written: let the email go
                                if (!restore(before)) return held();
                                setRecalled((count) => count + 1);
                                setPending((kept) =>
                                    kept.filter((each) => each.id !== id),
                                );
                                api.undo(id).catch((failure) => {
                                    send({ type: "drop" });
                                    if (ended(failure)) return;
                                    tell({ text: messages.compose.tooLate });
                                });
                            },
                        });
                    },
                    (failure) => {
                        sending.current -= 1;
                        setPending((kept) =>
                            kept.filter((each) => each !== shown),
                        );
                        restore(before);
                        if (ended(failure)) return;
                        setRecalled((count) => count + 1);
                        tell({ text: refusalOf(failure) });
                    },
                );
                return true;
            },
            attach: (files) => {
                const owner = latest.current.draft?.id;
                if (!owner) return;
                const flying = uploading.current;
                /**
                 * Counts a file of the draft that came, or failed to.
                 */
                const settle = () => {
                    const left = (flying.get(owner) ?? 1) - 1;
                    if (left > 0) flying.set(owner, left);
                    else flying.delete(owner);
                };
                for (const file of files) {
                    flying.set(owner, (flying.get(owner) ?? 0) + 1);
                    api.upload(file).then(
                        (upload) => {
                            settle();
                            const draft = latest.current.draft;
                            const gone = discarded.current;
                            // Keep a file with its draft while Undo may bring
                            // that back, and let go of one whose draft is gone
                            if (gone?.before.draft?.id === owner) {
                                gone.before = {
                                    ...gone.before,
                                    draft: {
                                        ...gone.before.draft,
                                        uploads: [
                                            ...gone.before.draft.uploads,
                                            upload,
                                        ],
                                    },
                                };
                                return;
                            }
                            if (draft?.id !== owner) return letGo(upload);
                            send({
                                type: "change",
                                change: {
                                    uploads: [...draft.uploads, upload],
                                },
                            });
                        },
                        (failure) => {
                            settle();
                            if (ended(failure)) return;
                            tell({ text: uploadRefusalOf(failure, file.name) });
                        },
                    );
                }
            },
            detach: (id) => {
                const draft = latest.current.draft;
                if (!draft) return;
                send({
                    type: "change",
                    change: {
                        uploads: draft.uploads.filter(
                            (upload) => upload.id !== id,
                        ),
                    },
                });
                letGo({ id });
            },
        };
    }, [state, pending, recalled, name, ended, release, send, tell, user]);

    return <DraftContext value={drafting}>{children}</DraftContext>;
}

/**
 * Removes from the server a file that no draft has any more, which it would
 * remove itself after a day.
 */
const letGo = ({ id }: Pick<Upload, "id">) =>
    void api.dropUpload(id).catch(() => undefined);

/**
 * Tells why the server refused an email.
 */
function refusalOf(failure: unknown) {
    const code = failure instanceof ApiError ? failure.code : "";
    if (code === "address") return messages.compose.badAddress;
    if (code === "size") return messages.compose.filesTooLarge;
    if (code === "upload") return messages.compose.fileGone;
    return messages.compose.failed;
}

/**
 * Tells why the server refused a file.
 */
function uploadRefusalOf(failure: unknown, name: string) {
    if (!(failure instanceof ApiError))
        return messages.compose.uploadFailed(name);
    if (failure.code === "uploads") return messages.compose.tooManyFiles;
    if (failure.code === "size" || failure.status === 413) {
        return messages.compose.tooLarge(name);
    }
    return messages.compose.uploadFailed(name);
}

/**
 * The draft, and the ways to write, move and send it.
 */
export function useDraft(): Drafting {
    const drafting = useContext(DraftContext);
    if (!drafting) {
        throw new Error("useDraft must be used inside a DraftProvider.");
    }
    return drafting;
}
