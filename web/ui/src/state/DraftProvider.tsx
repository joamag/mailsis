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
import type { ConversationView } from "../api/types";
import { messages } from "../strings/messages";
import {
    bodyOf,
    busy,
    docked,
    draftOf,
    draftReducer,
    emptyDraft,
    initialDraft,
    recipients,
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
import { useToast } from "./ToastProvider";

/**
 * How long the draft rests before it is saved, in milliseconds.
 */
export const SAVE_REST = 700;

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
    const all = [
        ...recipients(draft.to),
        ...recipients(draft.cc),
        ...recipients(draft.bcc),
    ];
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
    const { user } = useSession();
    const { current } = useMail();
    const { tell } = useToast();
    const latest = useRef(state);
    const loaded = useRef(false);
    const saved = useRef("null");
    const where = useRef(current);

    /**
     * Changes the draft, and its copy at once, for what is done next.
     */
    const send = useCallback((action: DraftAction) => {
        latest.current = draftReducer(latest.current, action);
        // Inside a move, the screen draws it in its transition
        const held = hold(() =>
            dispatch({ type: "restore", state: latest.current }),
        );
        if (!held) dispatch(action);
    }, []);

    // The draft kept on the server comes back, minimised, as the app opens
    useEffect(() => {
        api.draft().then(
            ({ draft }) => {
                loaded.current = true;
                const kept = draftOf(draft);
                // A draft started while it was asked for is the one kept
                if (!kept || latest.current.draft) return;
                const restored = docked(kept);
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
    }, [send]);

    // The draft is kept on the server once the typing rests
    useEffect(() => {
        if (!loaded.current) return;
        const data = JSON.stringify(state.draft ?? null);
        if (data === saved.current) return;
        const timer = window.setTimeout(() => {
            saved.current = data;
            const saving = state.draft
                ? api.saveDraft(state.draft)
                : api.dropDraft();
            saving.catch(() => undefined);
        }, SAVE_REST);
        return () => window.clearTimeout(timer);
    }, [state.draft]);

    // A reply belongs to its email, and leaves the box when another shows
    useEffect(() => {
        where.current = current;
        send({ type: "leave", thread: current });
    }, [current, send]);

    // A reply that was shown at once is dropped once the server has it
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
                send({ type: "compose", draft: emptyDraft(fields) });
            },
            reply: (mode, conversation) => {
                const draft = latest.current.draft;
                const here =
                    draft?.inline && draft.thread === conversation.thread;
                if (busy(draft) && !here) return held();
                send({
                    type: "reply",
                    draft: replyDraft(
                        mode,
                        conversation,
                        user?.address ?? "",
                        Date.now(),
                        here ? draft : undefined,
                    ),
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
                if (busy(before.draft)) {
                    tell({
                        text: messages.compose.discarded,
                        undo: () => {
                            if (!restore(before)) held();
                        },
                    });
                }
            },
            send: () => {
                const before = latest.current;
                const draft = before.draft;
                if (!draft) return false;
                if (draft.inline && draft.folded) {
                    send({ type: "fold", folded: false });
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
                // A reply shows in its conversation at once
                const shown: Pending | undefined =
                    draft.replyTo && draft.thread
                        ? {
                              id: `pending-${Date.now()}`,
                              thread: draft.thread,
                              body,
                              date: Date.now(),
                          }
                        : undefined;
                send({ type: "drop" });
                if (shown) setPending((kept) => [...kept, shown]);
                api.send({
                    to: recipients(draft.to),
                    cc: recipients(draft.cc),
                    bcc: recipients(draft.bcc),
                    subject: draft.subject,
                    body,
                    reply_to: draft.replyTo,
                    forward: draft.forward,
                    uploads: draft.uploads.map((upload) => upload.id),
                }).then(
                    ({ id }) => {
                        setPending((kept) =>
                            kept.map((each) =>
                                each === shown ? { ...each, id } : each,
                            ),
                        );
                        tell({
                            text: messages.compose.sent(whomOf(draft)),
                            undo: () => {
                                // The draft being written is never lost: the email goes
                                if (!restore(before)) return held();
                                setRecalled((count) => count + 1);
                                setPending((kept) =>
                                    kept.filter((each) => each.id !== id),
                                );
                                api.undo(id).catch(() => {
                                    send({ type: "drop" });
                                    tell({ text: messages.compose.tooLate });
                                });
                            },
                        });
                    },
                    (failure) => {
                        setPending((kept) =>
                            kept.filter((each) => each !== shown),
                        );
                        restore(before);
                        setRecalled((count) => count + 1);
                        tell({
                            text:
                                failure instanceof ApiError &&
                                failure.code === "address"
                                    ? messages.compose.badAddress
                                    : messages.compose.failed,
                        });
                    },
                );
                return true;
            },
            attach: (files) => {
                for (const file of files) {
                    api.upload(file).then(
                        (upload) => {
                            const draft = latest.current.draft;
                            if (draft)
                                send({
                                    type: "change",
                                    change: {
                                        uploads: [...draft.uploads, upload],
                                    },
                                });
                        },
                        (failure) =>
                            tell({
                                text:
                                    failure instanceof ApiError &&
                                    (failure.code === "size" ||
                                        failure.status === 413)
                                        ? messages.compose.tooLarge(file.name)
                                        : messages.compose.uploadFailed(
                                              file.name,
                                          ),
                            }),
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
                api.dropUpload(id).catch(() => undefined);
            },
        };
    }, [state, pending, recalled, send, tell, user]);

    return <DraftContext value={drafting}>{children}</DraftContext>;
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
