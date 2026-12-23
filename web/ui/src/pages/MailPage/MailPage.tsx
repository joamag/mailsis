import {
    useCallback,
    useEffect,
    useLayoutEffect,
    useRef,
    useState,
} from "react";
import { flushSync } from "react-dom";
import { api, fileUrl } from "../../api/client";
import type {
    Conversation as Row,
    FileView,
    Kind,
    MessageView,
    Person,
    PersonStats,
} from "../../api/types";
import { EmptyState } from "../../components/organisms/EmptyState/EmptyState";
import { HintBar } from "../../components/molecules/HintBar/HintBar";
import { CommandBox } from "../../components/organisms/CommandBox/CommandBox";
import { ComposeWindow } from "../../components/organisms/ComposeWindow/ComposeWindow";
import {
    Conversation,
    verdictOf,
} from "../../components/organisms/Conversation/Conversation";
import { Courier, pickupOf } from "../../components/organisms/Courier/Courier";
import { Header } from "../../components/organisms/Header/Header";
import { MessageList } from "../../components/organisms/MessageList/MessageList";
import type { RowAction } from "../../components/organisms/MessageList/MessageList";
import { MessageToolbar } from "../../components/organisms/MessageToolbar/MessageToolbar";
import { PersonCard } from "../../components/organisms/PersonCard/PersonCard";
import type { Anchor } from "../../components/organisms/PersonCard/PersonCard";
import { PicturePreview } from "../../components/organisms/PicturePreview/PicturePreview";
import { RawMessage } from "../../components/organisms/RawMessage/RawMessage";
import { ReplyBox } from "../../components/organisms/ReplyBox/ReplyBox";
import { Sidebar } from "../../components/organisms/Sidebar/Sidebar";
import { Toast } from "../../components/organisms/Toast/Toast";
import { MailTemplate } from "../../components/templates/MailTemplate/MailTemplate";
import { commandsOf, matching } from "../../state/commands";
import type { CommandId } from "../../state/commands";
import {
    answeredOf,
    divertedOf,
    fullOf,
    nameOf,
    onceOf,
    othersOf,
    peopleOf,
    repliedOf,
    written,
} from "../../state/draft";
import type { Mode, WindowState } from "../../state/draft";
import { useDraft } from "../../state/DraftProvider";
import { useKeys } from "../../state/keys";
import type { Keys } from "../../state/keys";
import type { Place } from "../../state/mail";
import { useMail } from "../../state/MailProvider";
import { listen, morph, move, skip } from "../../state/motion";
import { useNarrow } from "../../state/narrow";
import type { View } from "../../state/preferences";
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
 * How many emails the command box finds.
 */
export const FOUND_EMAILS = 4;

/**
 * How long a name is pointed at before its card opens, and how long the
 * card stays once the pointer leaves it, in milliseconds.
 */
export const CARD_OPEN = 220;
export const CARD_CLOSE = 240;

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
    const drafting = useDraft();
    const wanted = useRef<Mode>(undefined);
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
    const [palette, setPalette] = useState<string | null>(null);
    const [found, setFound] = useState<Row[]>([]);
    const [card, setCard] = useState<{
        person: Person;
        anchor: Anchor;
        stats?: PersonStats;
    }>();
    const cardTimer = useRef<number>(undefined);
    const sheet = useRef<HTMLElement>(null);
    const box = useRef<HTMLElement>(null);
    const [flight, setFlight] = useState<{
        id: number;
        from: { left: number; width: number };
        recalled: number;
    }>();

    const { place, rows, ready, selected, open, info, counts, fresh } =
        mail.state;
    const view =
        narrow && preferences.view === "split" ? "list" : preferences.view;
    const sided = preferences.sidebar && !narrow && view !== "focus";
    const me = { address: user?.address ?? "", name: user?.name ?? "" };
    const current = mail.current;
    const index = rows.findIndex((row) => row?.thread === current);
    const row = index >= 0 ? rows[index] : undefined;

    const { draft, window: shape, invalid } = drafting.state;

    // Write a reply asked for before its email was open once it is
    useEffect(() => {
        if (wanted.current && mail.conversation) {
            drafting.reply(wanted.current, mail.conversation);
            wanted.current = undefined;
        }
    }, [mail.conversation, drafting]);

    // End the move on a press while the screen moves, and let it go to what is under it
    useEffect(() => listen(), []);

    /**
     * Opens a conversation over the list, its row growing into the email.
     */
    const openFrom = (thread: string) =>
        move(() => mail.open(thread), { move: "open", from: thread });

    /**
     * Goes back to the list, the email going back into its row.
     */
    const back = () => move(() => mail.open(null), { move: "open", to: open });

    /**
     * Moves to the next or the previous conversation. The text of an email
     * that shows comes from below or from above, while in the list the
     * highlight moves alone.
     */
    const step = (delta: number) => {
        if (!current) return mail.step(delta);
        move(() => mail.step(delta), { move: delta > 0 ? "next" : "prev" });
    };

    /**
     * Moves a conversation out of the list, the rows below making room.
     */
    const leave = (change: () => void) => move(change, { move: "leave" });

    const changeView = (next: View) => {
        if (next !== preferences.view) {
            move(() => preferences.setView(next), { move: "view" });
        }
    };

    /**
     * Shows or hides the sidebar. Turned on from Focus, it goes to Split.
     */
    const changeSidebar = (on: boolean) =>
        move(
            () => {
                preferences.setSidebar(on);
                if (on && view === "focus") preferences.setView("split");
            },
            { move: "side" },
        );

    const go = (to: Place) => move(() => mail.go(to), { move: "swap" });

    // Find the emails of the command box, once the typing rests
    const typed = palette?.trim() ?? "";
    useEffect(() => {
        if (typed.length < 2) return;
        let wanted = true;
        const timer = window.setTimeout(
            () =>
                api
                    .conversations({ q: typed, offset: 0, limit: FOUND_EMAILS })
                    .then(
                        (page) => wanted && setFound(page.conversations),
                        () => wanted && setFound([]),
                    ),
            SEARCH_REST,
        );
        return () => {
            wanted = false;
            window.clearTimeout(timer);
        };
    }, [typed]);

    /**
     * Does what a command of the command box stands for, once it is closed.
     */
    const command = (id: CommandId) => {
        setPalette(null);
        if (id.startsWith("folder:")) {
            setQuery("");
            return go({ folder: id.slice(7) as Place["folder"], query: "" });
        }
        const commands: Record<string, () => void> = {
            list: () => changeView("list"),
            split: () => changeView("split"),
            focus: () => changeView("focus"),
            sidebar: () => !narrow && changeSidebar(!sided),
            compose: () => compose(),
            reply: () => respond("reply"),
            all: () => respond("all"),
            forward: () => respond("forward"),
            archive: () => leave(() => mail.archive()),
            later: () => leave(() => mail.later()),
            star: () => mail.toggleStar(),
            raw: () => showRaw(),
            theme: preferences.toggleTheme,
            signOut,
        };
        commands[id]();
    };

    /**
     * Goes to a place, a folder or a type, leaving the search.
     */
    const goTo = (folder: Place["folder"], kind?: Kind) => {
        setQuery("");
        go({ folder, kind, query: "" });
    };

    const compose: typeof drafting.compose = (fields) =>
        move(() => drafting.compose(fields), { move: "comp" });

    const discard = () => move(drafting.discard, { move: "comp" });

    /**
     * Changes the size of the compose window. To and from the middle of the
     * screen it moves its real edges in a spring, and it folds otherwise.
     */
    const reshape = (next: WindowState) => {
        if (next !== "big" && shape !== "big") {
            return move(() => drafting.setWindow(next), { move: "comp" });
        }
        const from = sheet.current?.getBoundingClientRect();
        skip();
        flushSync(() => drafting.setWindow(next));
        if (sheet.current) morph(sheet.current, from);
    };

    /**
     * Moves the reply into the compose window, which grows out of the box.
     */
    const pop = () => {
        const from = box.current?.getBoundingClientRect();
        skip();
        flushSync(() => drafting.pop());
        if (sheet.current) morph(sheet.current, from);
    };

    /**
     * Sends the draft. Its window folds into the basket of the balloon,
     * which carries it away while the user is already back at work.
     */
    const sendDraft = () => {
        const from = (
            draft?.inline ? box : sheet
        ).current?.getBoundingClientRect();
        const fold = from && {
            from,
            x: pickupOf(from.left, from.width, window.innerWidth),
            y: window.innerHeight - 86,
        };
        let sent = false;
        move(
            () => {
                sent = drafting.send();
            },
            { move: "send", fold },
        );
        if (sent && from) {
            setFlight({
                id: Date.now(),
                from: { left: from.left, width: from.width },
                recalled: drafting.recalled,
            });
        }
    };

    /**
     * Opens the card of a person, from their name or avatar: at once when
     * pressed, and after a moment when pointed at. What the mailbox holds
     * of them comes after it.
     */
    const showCard = (person: Person, element: HTMLElement, now: boolean) => {
        window.clearTimeout(cardTimer.current);
        const open = () => {
            const { top, bottom, left, right } =
                element.getBoundingClientRect();
            setCard({ person, anchor: { top, bottom, left, right } });
            api.person(person.address, current ?? undefined).then(
                (stats) =>
                    setCard((shown) =>
                        shown?.person === person ? { ...shown, stats } : shown,
                    ),
                () => undefined,
            );
        };
        if (now) open();
        else cardTimer.current = window.setTimeout(open, CARD_OPEN);
    };

    /**
     * Closes the card a moment after the pointer leaves, unless it comes back.
     */
    const leaveCard = () => {
        window.clearTimeout(cardTimer.current);
        cardTimer.current = window.setTimeout(
            () => setCard(undefined),
            CARD_CLOSE,
        );
    };

    const closeCard = () => {
        window.clearTimeout(cardTimer.current);
        setCard(undefined);
    };

    // Close a card as the page scrolls, and let its timer go with the page
    useEffect(() => {
        if (!card) return;
        const scroll = () => setCard(undefined);
        document.addEventListener("scroll", scroll, true);
        return () => document.removeEventListener("scroll", scroll, true);
    }, [card]);
    useEffect(() => () => window.clearTimeout(cardTimer.current), []);

    // Tell whether the sender checks of the newest email of the card's person passed
    const theirs =
        card &&
        mail.conversation?.messages
            .filter((message) => message.from.address === card.person.address)
            .at(-1);
    const verdict = theirs ? verdictOf(theirs) : undefined;

    // Find the email a reply answers, of the conversation that shows: that of
    // the draft written there, whatever came since, or else the newest
    const writing =
        draft?.inline && draft.thread === mail.conversation?.thread
            ? draft
            : undefined;
    const answered =
        mail.conversation &&
        (mail.conversation.messages.find(
            (message) => message.id === (writing?.replyTo ?? writing?.forward),
        ) ??
            answeredOf(mail.conversation, me.address));
    const diverted = !!answered && divertedOf(answered, me.address);

    /**
     * Answers the conversation that shows, opening the chosen one first.
     */
    const respond = (mode: Mode) => {
        if (mail.conversation) return drafting.reply(mode, mail.conversation);
        if (!selected) return;
        wanted.current = mode;
        openFrom(selected);
    };

    // Gather the people of the mailbox, whom the address fields suggest
    const people = peopleOf(rows, me.address);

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

    const actOn = (thread: string, action: RowAction) => {
        if (action === "open") {
            if (view === "split") mail.select(thread);
            else openFrom(thread);
        } else if (action === "star") mail.toggleStar(thread);
        else if (action === "archive") leave(() => mail.archive(thread));
        else if (action === "later") leave(() => mail.later(thread));
        else mail.toggleRead(thread);
    };
    const acting = useRef(actOn);
    // Keep what a row does known as it is drawn, so that the rows, which
    // are told it once, aren't drawn again each time the page is
    useLayoutEffect(() => {
        acting.current = actOn;
    });
    const act = useCallback(
        (thread: string, action: RowAction) => acting.current(thread, action),
        [],
    );

    const keys: Keys = {
        j: () => step(1),
        ArrowDown: () => step(1),
        k: () => step(-1),
        ArrowUp: () => step(-1),
        Enter: () => {
            if (!open && selected && view !== "split") openFrom(selected);
        },
        e: () => leave(() => mail.archive()),
        l: () => leave(() => mail.later()),
        s: () => mail.toggleStar(),
        "#": () => leave(() => mail.trash()),
        v: () => showRaw(),
        b: () => !narrow && changeSidebar(!sided),
        "1": () => changeView("list"),
        "2": () => changeView("split"),
        "3": () => changeView("focus"),
        "/": () => (sided ? search.current?.focus() : setPalette("")),
        "Mod+k": () => setPalette(""),
        c: () => compose(),
        r: () => respond("reply"),
        a: () => respond("all"),
        f: () => respond("forward"),
        Escape: (event) => {
            const target =
                event.target instanceof HTMLElement ? event.target : null;
            if (raw) return setRaw(undefined);
            if (preview) return setPreview(undefined);
            if (card) return closeCard();
            if (palette !== null) return setPalette(null);
            // Fold the reply being written, keeping its text
            if (
                draft?.inline &&
                !draft.folded &&
                target?.closest("[data-reply]")
            ) {
                drafting.fold(true);
                return;
            }
            // Bring the maximised window back to the corner
            if (draft && !draft.inline && shape === "big")
                return reshape("open");
            // Minimise the draft being typed, never discarding it
            if (
                draft &&
                !draft.inline &&
                shape === "open" &&
                target?.closest("[data-compose]")
            ) {
                return reshape("small");
            }
            if (open && view !== "split") return back();
            if (place.query) {
                setQuery("");
                go({ folder: place.folder, query: "" });
                return;
            }
            if (draft && !draft.inline && shape === "open") reshape("small");
        },
    };
    // Leave what is behind a dialog alone, but for closing it
    useKeys(
        raw || preview || palette !== null ? { Escape: keys.Escape } : keys,
    );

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
                    folder={place.folder}
                    kind={place.kind}
                    counts={counts}
                    dark={shownTheme() === "dark"}
                    onSidebar={() => changeSidebar(!sided)}
                    onView={changeView}
                    onSearch={searchFor}
                    onClearSearch={() => searchFor("")}
                    onFolder={(folder) => goTo(folder)}
                    onKind={(kind) => goTo("inbox", kind)}
                    onTheme={preferences.toggleTheme}
                    onSignOut={signOut}
                    onCommands={() => setPalette("")}
                    onCompose={() => compose()}
                />
            }
            sidebar={
                <Sidebar
                    folder={place.folder}
                    kind={place.kind}
                    searching={!!place.query}
                    counts={counts}
                    dark={shownTheme() === "dark"}
                    onCompose={() => compose()}
                    onFolder={(folder) => goTo(folder)}
                    onKind={(kind) => goTo("inbox", kind)}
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
                        unread={
                            row
                                ? row.unread
                                : !!mail.conversation?.messages.some(
                                      (message) => !message.seen,
                                  )
                        }
                        starred={
                            row
                                ? row.starred
                                : !!mail.conversation?.messages.some(
                                      (message) => message.starred,
                                  )
                        }
                        position={
                            index >= 0
                                ? { index: index + 1, total: rows.length }
                                : undefined
                        }
                        onBack={back}
                        onArchive={() => leave(() => mail.archive())}
                        onLater={() => leave(() => mail.later())}
                        onRead={() => mail.toggleRead()}
                        onStar={() => mail.toggleStar()}
                        onTrash={() => leave(() => mail.trash())}
                        onPrevious={() => step(-1)}
                        onNext={() => step(1)}
                        onReply={() => respond("reply")}
                    />
                )
            }
            mailKey={current}
            mail={
                mail.conversation && answered ? (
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
                        pending={drafting.pending.filter(
                            (each) => each.thread === current,
                        )}
                        onEarlier={mail.earlier}
                        onPerson={showCard}
                        onPersonLeave={leaveCard}
                        onEditAgain={(message) =>
                            compose({
                                to: onceOf(message.to)
                                    .map((person) =>
                                        written(person.name, person.address),
                                    )
                                    .join(", "),
                                cc: onceOf(message.cc, message.to)
                                    .map((person) =>
                                        written(person.name, person.address),
                                    )
                                    .join(", "),
                                copies: message.cc.length > 0,
                                subject: message.subject,
                                body: message.text,
                            })
                        }
                        after={
                            <ReplyBox
                                ref={box}
                                me={me}
                                to={repliedOf(answered, me.address).map(
                                    diverted ? fullOf : nameOf,
                                )}
                                sender={
                                    diverted ? answered.from.address : undefined
                                }
                                others={othersOf(answered, me.address).map(
                                    nameOf,
                                )}
                                draft={writing}
                                invalid={invalid}
                                people="people"
                                onReply={respond}
                                onChange={drafting.change}
                                onSend={sendDraft}
                                onPop={pop}
                                onDiscard={discard}
                            />
                        }
                    />
                ) : current ? null : (
                    ready && empty
                )
            }
            hints={
                view === "focus" && (
                    <HintBar
                        label={messages.mail.hints.label}
                        hints={
                            open
                                ? messages.mail.hints.reading
                                : messages.mail.hints.choosing
                        }
                    />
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
                    <datalist id="people">
                        {people.map((person) => (
                            <option
                                key={person.address}
                                value={written(person.name, person.address)}
                            />
                        ))}
                    </datalist>
                    {draft && !draft.inline && (
                        <ComposeWindow
                            ref={sheet}
                            draft={draft}
                            window={shape}
                            invalid={invalid}
                            people="people"
                            onChange={drafting.change}
                            onWindow={reshape}
                            onDiscard={discard}
                            onSend={sendDraft}
                            onAttach={drafting.attach}
                            onDetach={drafting.detach}
                        />
                    )}
                    {card && (
                        <PersonCard
                            person={card.person}
                            stats={card.stats}
                            own={card.person.address === me.address}
                            unread={counts.folders.inbox ?? 0}
                            verified={
                                verdict === "verified"
                                    ? true
                                    : verdict === "failed"
                                      ? false
                                      : undefined
                            }
                            now={now}
                            anchor={card.anchor}
                            onOpen={(thread) => {
                                closeCard();
                                openFrom(thread);
                            }}
                            onWrite={() => {
                                closeCard();
                                compose({
                                    to: written(
                                        card.person.name,
                                        card.person.address,
                                    ),
                                });
                            }}
                            onAll={() => {
                                closeCard();
                                setQuery(card.person.address);
                                go({
                                    folder: place.folder,
                                    query: card.person.address,
                                });
                            }}
                            onPointerEnter={() =>
                                window.clearTimeout(cardTimer.current)
                            }
                            onPointerLeave={leaveCard}
                        />
                    )}
                    {palette !== null && (
                        <CommandBox
                            query={palette}
                            commands={matching(commandsOf(), palette)}
                            emails={typed.length > 1 ? found : []}
                            onQuery={setPalette}
                            onCommand={command}
                            onEmail={(thread) => {
                                setPalette(null);
                                openFrom(thread);
                            }}
                            onSearch={(text) => {
                                setPalette(null);
                                setQuery(text);
                                go({ folder: place.folder, query: text });
                            }}
                            onClose={() => setPalette(null)}
                        />
                    )}
                    {flight?.recalled === drafting.recalled && (
                        <Courier
                            key={flight.id}
                            from={flight.from}
                            onDone={() => setFlight(undefined)}
                        />
                    )}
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
