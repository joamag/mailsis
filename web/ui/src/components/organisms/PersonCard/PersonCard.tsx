import { useLayoutEffect, useRef, useState } from "react";
import type { Person, PersonStats } from "../../../api/types";
import { messages } from "../../../strings/messages";
import { Avatar } from "../../atoms/Avatar/Avatar";
import { Button } from "../../atoms/Button/Button";
import { TextButton } from "../../atoms/TextButton/TextButton";
import styles from "./PersonCard.module.css";

/**
 * How wide the card is, and how far it keeps from what it is about and
 * from the edges of the window, in pixels.
 */
export const CARD_WIDTH = 350;
const GAP = 8;

/**
 * Where a name or an avatar is on the screen.
 */
export type Anchor = {
    top: number;
    bottom: number;
    left: number;
    right: number;
};

/**
 * Says how the user and a person write to each other.
 */
export function lineOf(stats: PersonStats | undefined, own: boolean) {
    const words = messages.person;
    if (own) return words.you;
    if (!stats) return "";
    if (stats.automatic) return words.automatic;
    if (!stats.from_them) return words.wrote;
    if (stats.from_you) return words.each;
    return stats.from_them === 1 ? words.first : words.writes;
}

/**
 * Places the card below what it is about, above it when there is no room,
 * and beside it in short windows, so that it never covers it, always in
 * the window.
 */
export function placeOf(
    anchor: Anchor,
    height: number,
    room: { width: number; height: number },
) {
    const fit = (left: number) =>
        Math.max(GAP, Math.min(left, room.width - CARD_WIDTH - GAP));
    if (anchor.bottom + GAP + height <= room.height - GAP) {
        return { top: anchor.bottom + GAP, left: fit(anchor.left) };
    }
    if (anchor.top - GAP - height >= GAP) {
        return { top: anchor.top - GAP - height, left: fit(anchor.left) };
    }
    const top = Math.max(GAP, Math.min(anchor.top, room.height - height - GAP));
    const after = anchor.right + GAP;
    return {
        top,
        left:
            after + CARD_WIDTH <= room.width - GAP
                ? after
                : Math.max(GAP, anchor.left - GAP - CARD_WIDTH),
    };
}

type Props = {
    person: Person;
    /**
     * What the mailbox holds of them, once it has come.
     */
    stats?: PersonStats;
    /**
     * Whether the person is the user.
     */
    own: boolean;
    /**
     * Unread emails of the inbox, told on the user's own card.
     */
    unread: number;
    /**
     * Whether the sender checks of their email passed, when one is shown.
     */
    verified?: boolean;
    now: number;
    anchor: Anchor;
    onOpen: (thread: string) => void;
    onWrite: () => void;
    onAll: () => void;
    onPointerEnter: () => void;
    onPointerLeave: () => void;
};

/**
 * The card of a person, opened from their name or avatar. Everything on it
 * comes from the mailbox: how they write to the user, their address, their
 * checks, their messages and files, and a few other emails with them.
 */
export function PersonCard({
    person,
    stats,
    own,
    unread,
    verified,
    now,
    anchor,
    onOpen,
    onWrite,
    onAll,
    onPointerEnter,
    onPointerLeave,
}: Props) {
    const card = useRef<HTMLElement>(null);
    const [place, setPlace] = useState({
        top: anchor.bottom + GAP,
        left: anchor.left,
    });
    const [copied, setCopied] = useState(false);
    const words = messages.person;
    const name = person.name || person.address;

    // It is placed once its height is known, and again as it changes
    useLayoutEffect(() => {
        const height = card.current?.offsetHeight ?? 0;
        const next = placeOf(anchor, height, {
            width: window.innerWidth,
            height: window.innerHeight,
        });
        setPlace((shown) =>
            shown.top === next.top && shown.left === next.left ? shown : next,
        );
    }, [anchor, stats]);

    const copy = () =>
        navigator.clipboard?.writeText(person.address).then(
            () => setCopied(true),
            () => undefined,
        );

    return (
        <section
            ref={card}
            className={styles.card}
            role="dialog"
            aria-label={words.label(name)}
            style={place}
            onPointerEnter={onPointerEnter}
            onPointerLeave={onPointerLeave}
        >
            <header>
                <Avatar name={person.name} address={person.address} own={own} />
                <div>
                    <b>{name}</b>
                    <small>{lineOf(stats, own)}</small>
                </div>
            </header>
            <p className={styles.address}>
                <span>{person.address}</span>
                <TextButton
                    label={copied ? words.copied : words.copy}
                    onClick={copy}
                />
            </p>
            {stats && (
                <dl>
                    {own ? (
                        <>
                            <dt>{words.inbox}</dt>
                            <dd>{words.unread(unread)}</dd>
                            <dt>{words.sent}</dt>
                            <dd>{words.inSent(stats.sent ?? 0)}</dd>
                        </>
                    ) : (
                        <>
                            {stats.from_them > 0 && verified !== undefined && (
                                <>
                                    <dt>{words.sender}</dt>
                                    <dd
                                        className={
                                            verified ? styles.yes : styles.no
                                        }
                                    >
                                        {verified
                                            ? words.verified
                                            : words.failed}
                                    </dd>
                                </>
                            )}
                            <dt>{words.messages}</dt>
                            <dd>
                                {words.counted(stats.from_them, stats.from_you)}
                            </dd>
                            {stats.files > 0 && (
                                <>
                                    <dt>{words.files}</dt>
                                    <dd>{words.received(stats.files)}</dd>
                                </>
                            )}
                        </>
                    )}
                </dl>
            )}
            {!own && stats && stats.conversations.length > 0 && (
                <>
                    <h4>{words.others}</h4>
                    {stats.conversations.map((entry) => (
                        <button
                            key={entry.thread}
                            type="button"
                            className={styles.other}
                            onClick={() => onOpen(entry.thread)}
                        >
                            <span>
                                {entry.subject || messages.mail.noSubject}
                            </span>
                            <time>
                                {messages.mail.listTime(entry.date, now)}
                            </time>
                        </button>
                    ))}
                </>
            )}
            {!own && (
                <footer>
                    {!stats?.automatic && (
                        <Button
                            label={words.write}
                            icon="compose"
                            onClick={onWrite}
                        />
                    )}
                    <TextButton label={words.all} onClick={onAll} />
                </footer>
            )}
        </section>
    );
}
