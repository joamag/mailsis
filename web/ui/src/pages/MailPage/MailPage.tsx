import { useEffect, useRef, useState } from "react";
import { api, fileUrl } from "../../api/client";
import type { FileView, MessageView } from "../../api/types";
import { EmptyState } from "../../components/organisms/EmptyState/EmptyState";
import { Conversation } from "../../components/organisms/Conversation/Conversation";
import { Header } from "../../components/organisms/Header/Header";
import { MessageList } from "../../components/organisms/MessageList/MessageList";
import type { RowAction } from "../../components/organisms/MessageList/MessageList";
import { MessageToolbar } from "../../components/organisms/MessageToolbar/MessageToolbar";
import { PicturePreview } from "../../components/organisms/PicturePreview/PicturePreview";
import { RawMessage } from "../../components/organisms/RawMessage/RawMessage";
import { Sidebar } from "../../components/organisms/Sidebar/Sidebar";
import { Toast } from "../../components/organisms/Toast/Toast";
import { MailTemplate } from "../../components/templates/MailTemplate/MailTemplate";
import { useKeys } from "../../state/keys";
import { useMail } from "../../state/MailProvider";
import { useNarrow } from "../../state/narrow";
import { usePreferences } from "../../state/PreferencesProvider";
import { useSession } from "../../state/SessionProvider";
import { shownTheme } from "../../state/theme";
import { useTitle } from "../../state/title";
import { useToast } from "../../state/ToastProvider";
import { messages } from "../../strings/messages";

/**
 * How long the search waits for the typing to rest, in milliseconds.
 */
export const SEARCH_REST = 150;

/**
 * Tells the time every minute, so that "17:42" becomes "Yesterday" at midnight.
 */
function useNow() {
    const [now, setNow] = useState(() => Date.now());
    useEffect(() => {
        const timer = window.setInterval(() => setNow(Date.now()), 60 * 1000);
        return () => window.clearInterval(timer);
    }, []);
    return now;
}

/**
 * The mailbox of the signed-in user, connected to the state.
 */
export function MailPage() {
    const { user, signOut } = useSession();
    const preferences = usePreferences();
    const narrow = useNarrow();
    const mail = useMail();
    const { toast, dismiss } = useToast();
    const now = useNow();
    const [query, setQuery] = useState(mail.state.place.query);
    const [raw, setRaw] = useState<{ message: MessageView; text?: string }>();
    const [preview, setPreview] = useState<{
        message: MessageView;
        file: FileView;
    }>();
    const search = useRef<HTMLInputElement>(null);
    const rest = useRef<number>(undefined);

    const { place, rows, ready, selected, open, info, counts, fresh } =
        mail.state;
    const view =
        narrow && preferences.view === "split" ? "list" : preferences.view;
    const sided = preferences.sidebar && !narrow && view !== "focus";
    const me = { address: user?.address ?? "", name: user?.name ?? "" };
    const current = mail.current;
    const index = rows.findIndex((row) => row?.thread === current);
    const row = index >= 0 ? rows[index] : undefined;

    useTitle(place.query ? place.query : messages.mail.folders[place.folder]);
    useEffect(() => () => window.clearTimeout(rest.current), []);

    const searchFor = (text: string) => {
        setQuery(text);
        window.clearTimeout(rest.current);
        rest.current = window.setTimeout(
            () =>
                mail.go({
                    folder: place.folder,
                    kind: undefined,
                    query: text.trim(),
                }),
            SEARCH_REST,
        );
    };

    const showRaw = (message?: MessageView) => {
        const chosen = message ?? mail.conversation?.messages.at(-1);
        if (!chosen) return;
        setRaw({ message: chosen });
        api.raw(chosen.id).then(
            (text) =>
                setRaw((shown) =>
                    shown?.message.id === chosen.id
                        ? { message: chosen, text }
                        : shown,
                ),
            () => setRaw(undefined),
        );
    };

    const act = (thread: string, action: RowAction) => {
        if (action === "open") {
            if (view === "split") mail.select(thread);
            else mail.open(thread);
        } else if (action === "star") mail.toggleStar(thread);
        else if (action === "archive") mail.archive(thread);
        else if (action === "later") mail.later(thread);
        else mail.toggleRead(thread);
    };

    useKeys({
        j: () => mail.step(1),
        ArrowDown: () => mail.step(1),
        k: () => mail.step(-1),
        ArrowUp: () => mail.step(-1),
        Enter: () => {
            if (!open && selected && view !== "split") mail.open(selected);
        },
        e: () => mail.archive(),
        l: () => mail.later(),
        s: () => mail.toggleStar(),
        "#": () => mail.trash(),
        v: () => showRaw(),
        b: () => !narrow && preferences.setSidebar(!sided),
        "1": () => preferences.setView("list"),
        "2": () => preferences.setView("split"),
        "3": () => preferences.setView("focus"),
        "/": () => search.current?.focus(),
        Escape: () => {
            if (raw) return setRaw(undefined);
            if (preview) return setPreview(undefined);
            if (open && view !== "split") return mail.open(null);
            if (place.query) {
                setQuery("");
                mail.go({ folder: place.folder, query: "" });
            }
        },
    });

    const empty = place.query ? (
        <EmptyState
            title={messages.mail.empty.noResults}
            text={messages.mail.empty.noMatch(place.query)}
            asleep={false}
        />
    ) : (
        <EmptyState
            title={messages.mail.empty.title}
            text={messages.mail.empty.text}
        />
    );

    return (
        <MailTemplate
            view={view}
            sided={sided}
            reading={!!open}
            listLabel={messages.mail.list}
            readingLabel={messages.mail.reading}
            header={
                <Header
                    view={view}
                    sided={sided}
                    narrow={narrow}
                    query={query}
                    searchRef={search}
                    onSidebar={() => preferences.setSidebar(!sided)}
                    onView={preferences.setView}
                    onSearch={searchFor}
                    onClearSearch={() => searchFor("")}
                />
            }
            sidebar={
                <Sidebar
                    folder={place.folder}
                    kind={place.kind}
                    searching={!!place.query}
                    counts={counts}
                    dark={shownTheme() === "dark"}
                    onCompose={() => undefined}
                    onFolder={(folder) => {
                        setQuery("");
                        mail.go({ folder, query: "" });
                    }}
                    onKind={(kind) => {
                        setQuery("");
                        mail.go({ folder: "inbox", kind, query: "" });
                    }}
                    onTheme={preferences.toggleTheme}
                    onSignOut={signOut}
                />
            }
            list={
                <MessageList
                    rows={rows}
                    ready={ready}
                    layout={view}
                    narrow={narrow}
                    star={sided && view === "list"}
                    selected={view === "split" ? current : selected}
                    fresh={fresh}
                    me={me.address}
                    now={now}
                    label={messages.mail.list}
                    empty={
                        view !== "split"
                            ? empty
                            : place.query
                              ? messages.mail.empty.noResults
                              : messages.mail.empty.nothing
                    }
                    onAction={act}
                    onNeed={mail.need}
                />
            }
            toolbar={
                current && (
                    <MessageToolbar
                        back={view !== "split"}
                        unread={row?.unread ?? false}
                        starred={row?.starred ?? false}
                        position={
                            index >= 0
                                ? { index: index + 1, total: rows.length }
                                : undefined
                        }
                        onBack={() => mail.open(null)}
                        onArchive={() => mail.archive()}
                        onLater={() => mail.later()}
                        onRead={() => mail.toggleRead()}
                        onStar={() => mail.toggleStar()}
                        onTrash={() => mail.trash()}
                        onPrevious={() => mail.step(-1)}
                        onNext={() => mail.step(1)}
                        onReply={() => undefined}
                    />
                )
            }
            mailKey={current}
            mail={
                mail.conversation ? (
                    <Conversation
                        conversation={mail.conversation}
                        me={me}
                        now={now}
                        info={info}
                        onInfo={mail.toggleInfo}
                        onRaw={showRaw}
                        onPreview={(message, file) =>
                            setPreview({ message, file })
                        }
                    />
                ) : current ? null : (
                    ready && empty
                )
            }
            toast={
                toast && (
                    <Toast
                        key={toast.count}
                        text={toast.text}
                        undoLabel={messages.mail.undo}
                        onUndo={
                            toast.undo &&
                            (() => {
                                toast.undo?.();
                                dismiss();
                            })
                        }
                    />
                )
            }
            overlays={
                <>
                    {raw && (
                        <RawMessage
                            subject={
                                raw.message.subject || messages.mail.noSubject
                            }
                            raw={raw.text}
                            onClose={() => setRaw(undefined)}
                        />
                    )}
                    {preview && (
                        <PicturePreview
                            name={preview.file.name}
                            src={fileUrl(
                                preview.message.id,
                                preview.file.index,
                            )}
                            download={fileUrl(
                                preview.message.id,
                                preview.file.index,
                                true,
                            )}
                            onClose={() => setPreview(undefined)}
                        />
                    )}
                </>
            }
        />
    );
}
