import { memo, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import type { Conversation } from "../../../api/types";
import { toneOf } from "../../../state/delivery";
import { messages } from "../../../strings/messages";
import { Chip } from "../../atoms/Chip/Chip";
import { MessageRow } from "../../molecules/MessageRow/MessageRow";
import type { RowLayout } from "../../molecules/MessageRow/MessageRow";
import styles from "./MessageList.module.css";

/**
 * What can be done to a row from the list.
 */
export type RowAction = "open" | "star" | "archive" | "later" | "read";

type Props = {
    rows: (Conversation | undefined)[];
    ready: boolean;
    layout: RowLayout;
    narrow: boolean;
    /**
     * Gives the rows a star at their start, as List does with the sidebar.
     */
    star: boolean;
    selected: string | null;
    fresh: string[];
    /**
     * The address of the user, whose own emails name who they went to.
     */
    me: string;
    now: number;
    /**
     * What shows when there is no row: a word, or something of its own.
     */
    empty: ReactNode;
    label: string;
    onAction: (thread: string, action: RowAction) => void;
    /**
     * Tells the rows in view, between two positions, for the ones that
     * haven't come, or may have changed, to be asked for.
     */
    onNeed: (from: number, to: number) => void;
};

/**
 * Rows drawn above and below the ones in view, so that scrolling never shows a gap.
 */
const AHEAD = 8;

/**
 * How long the first rows take to come in, one after the other, in milliseconds.
 */
export const INTRO_TIME = 500;

/**
 * Space above the first row and below the last one.
 */
const BELOW = 90;

/**
 * The height of a row, in each layout, and on phones.
 */
export const heightOf = (layout: RowLayout, narrow: boolean) =>
    narrow ? 58 : { list: 44, split: 60, focus: 56 }[layout];

const aboveOf = (layout: RowLayout) => (layout === "focus" ? 26 : 6);

/**
 * Who a conversation is with: who wrote its newest email, or, for the
 * user's own, who it went to.
 */
export const whoOf = (conversation: Conversation, me: string) => {
    const { from, to } = conversation.latest;
    if (from.address === me && to.length) {
        return to[0].name || to[0].address;
    }
    return from.name || from.address;
};

type RowProps = {
    conversation: Conversation;
    layout: RowLayout;
    chosen: boolean;
    star: boolean;
    fresh: boolean;
    me: string;
    now: number;
    top: number;
    onAction: (thread: string, action: RowAction) => void;
};

/**
 * A row in its place, drawn again only when what it shows changes.
 */
const ListRow = memo(function ListRow({
    conversation,
    layout,
    chosen,
    star,
    fresh,
    me,
    now,
    top,
    onAction,
}: RowProps) {
    const { thread, latest } = conversation;
    const who = whoOf(conversation, me);
    const subject = latest.subject || messages.mail.noSubject;
    const words = messages.mail.toolbar;
    return (
        <div
            className={styles.place}
            style={{ transform: `translateY(${top}px)` }}
            data-row={thread}
        >
            <MessageRow
                layout={layout}
                who={who}
                subject={subject}
                preview={latest.preview}
                time={messages.mail.listTime(latest.date, now)}
                unread={conversation.unread}
                starred={conversation.starred}
                files={conversation.files > 0}
                chosen={chosen}
                star={star}
                fresh={fresh}
                badge={
                    conversation.delivery &&
                    conversation.delivery !== "delivered" && (
                        <Chip
                            label={
                                messages.delivery.states[conversation.delivery]
                            }
                            tone={toneOf(conversation.delivery)}
                        />
                    )
                }
                label={messages.mail.row(subject, who, conversation.unread)}
                labels={{
                    star: words.star,
                    archive: words.archive,
                    later: words.later,
                    read: conversation.unread ? words.read : words.unread,
                }}
                onOpen={() => onAction(thread, "open")}
                onStar={() => onAction(thread, "star")}
                onArchive={() => onAction(thread, "archive")}
                onLater={() => onAction(thread, "later")}
                onRead={() => onAction(thread, "read")}
            />
        </div>
    );
});

/**
 * The list of conversations. Only the rows in view are drawn, so that a
 * mailbox of tens of thousands feels like one of ten, and the highlight of
 * the chosen row is one element that moves from row to row.
 */
export function MessageList({
    rows,
    ready,
    layout,
    narrow,
    star,
    selected,
    fresh,
    me,
    now,
    empty,
    label,
    onAction,
    onNeed,
}: Props) {
    const scroller = useRef<HTMLDivElement>(null);
    const [view, setView] = useState({ top: 0, height: 800 });
    const [intro, setIntro] = useState(!ready);
    const height = heightOf(layout, narrow);
    const above = aboveOf(layout);
    const chosen = rows.findIndex((row) => row?.thread === selected);
    const first = Math.max(0, Math.floor((view.top - above) / height) - AHEAD);
    const last = Math.min(
        rows.length - 1,
        Math.ceil((view.top + view.height - above) / height) + AHEAD,
    );

    // Follow the size of the list as the window changes
    useLayoutEffect(() => {
        const element = scroller.current;
        if (!element) return;
        const measure = () =>
            setView({
                top: element.scrollTop,
                height: element.clientHeight || 800,
            });
        measure();
        if (typeof ResizeObserver === "undefined") return;
        const observer = new ResizeObserver(measure);
        observer.observe(element);
        return () => observer.disconnect();
    }, []);

    // Bring the first rows in one after the other, once
    useEffect(() => {
        if (!intro || !ready) return;
        const timer = window.setTimeout(() => setIntro(false), INTRO_TIME);
        return () => window.clearTimeout(timer);
    }, [intro, ready]);

    // Tell the rows in view, as they change and as they are scrolled
    useEffect(() => {
        if (rows.length) onNeed(first, last);
    }, [rows, first, last, onNeed]);

    // Keep the chosen row in view as it moves
    useEffect(() => {
        const element = scroller.current;
        if (!element || chosen < 0) return;
        const top = above + chosen * height;
        if (top < element.scrollTop) {
            element.scrollTop = Math.max(0, top - above);
        } else if (top + height > element.scrollTop + element.clientHeight) {
            element.scrollTop = top + height - element.clientHeight + 8;
        }
    }, [chosen, height, above]);

    const drawn = [];
    for (let index = first; index <= last; index++) {
        const conversation = rows[index];
        if (!conversation) continue;
        drawn.push(
            <ListRow
                key={conversation.thread}
                conversation={conversation}
                layout={layout}
                chosen={index === chosen}
                star={star}
                fresh={fresh.includes(conversation.thread)}
                me={me}
                now={now}
                top={above + index * height}
                onAction={onAction}
            />,
        );
    }

    return (
        <div
            ref={scroller}
            className={[styles.list, styles[layout]].filter(Boolean).join(" ")}
            data-motion="list"
            tabIndex={-1}
            aria-label={label}
            role="region"
            onScroll={(event) => {
                const element = event.currentTarget;
                setView({
                    top: element.scrollTop,
                    height: element.clientHeight || 800,
                });
            }}
        >
            {ready && rows.length === 0 ? (
                typeof empty === "string" ? (
                    <p className={styles.none}>{empty}</p>
                ) : (
                    empty
                )
            ) : (
                <div
                    className={
                        intro && ready
                            ? `${styles.track} ${styles.intro}`
                            : styles.track
                    }
                    style={{ height: above + rows.length * height + BELOW }}
                >
                    {chosen >= 0 && (
                        <i
                            className={styles.highlight}
                            data-motion="cur"
                            style={{
                                transform: `translateY(${above + chosen * height}px)`,
                                height,
                            }}
                            aria-hidden="true"
                        />
                    )}
                    {drawn}
                </div>
            )}
        </div>
    );
}
