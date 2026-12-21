import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { fileUrl, htmlUrl } from "../../../api/client";
import type {
    ConversationView,
    DeliveryState,
    FileView,
    MessageView,
    Person,
} from "../../../api/types";
import { summaryOf } from "../../../state/delivery";
import { messages } from "../../../strings/messages";
import { Avatar } from "../../atoms/Avatar/Avatar";
import type { IconName } from "../../atoms/Icon/Icon";
import { TextButton } from "../../atoms/TextButton/TextButton";
import { FileChip } from "../../molecules/FileChip/FileChip";
import { Notice } from "../../molecules/Notice/Notice";
import { DeliveryDetails } from "../DeliveryDetails/DeliveryDetails";
import { SentDetails } from "../SentDetails/SentDetails";
import styles from "./Conversation.module.css";

/**
 * Types of files that open in a new tab, rather than downloading.
 */
const OPENS = ["application/pdf"];

/**
 * The icon of where a sent email stands.
 */
const STATE_ICONS: Record<DeliveryState, IconName> = {
    sending: "send",
    delivered: "read",
    retrying: "later",
    failed: "close",
};

type Props = {
    conversation: ConversationView;
    me: { address: string; name: string };
    now: number;
    /**
     * Whether the delivery details show.
     */
    info: boolean;
    onInfo: () => void;
    onRaw: (message: MessageView) => void;
    onPreview: (message: MessageView, file: FileView) => void;
    /**
     * What comes under the last message, such as the box to reply.
     */
    after?: ReactNode;
    /**
     * Replies just sent, shown at once, before the server has them.
     */
    pending?: { id: string; body: string; date: number }[];
    /**
     * Starts a new draft from an email that wasn't delivered.
     */
    onEditAgain?: (message: MessageView) => void;
    /**
     * Brings the older emails of the conversation, left out at first.
     */
    onEarlier?: () => void;
    /**
     * Tells of a person whose name or avatar is pointed at, or pressed
     * when `now` is set, from the element it is on.
     */
    onPerson?: (person: Person, element: HTMLElement, now: boolean) => void;
    /**
     * Tells that the pointer left a name or an avatar.
     */
    onPersonLeave?: () => void;
};

/**
 * The email of the conversation that tells whether its sender is who they
 * say: the newest that isn't the user's own.
 */
export const checkedOf = (conversation: ConversationView, me: string) =>
    [...conversation.messages]
        .reverse()
        .find((message) => message.from.address !== me);

/**
 * Whether the sender of an email passed every check, failed one, or wasn't checked.
 */
export const verdictOf = (message?: MessageView) => {
    if (!message?.checks) return "unchecked";
    const results = Object.values(message.checks);
    if (results.includes("fail")) return "failed";
    return results.every((result) => result === "pass")
        ? "verified"
        : "unchecked";
};

/**
 * The HTML of an email, cleaned by the server and shown in a frame where
 * no script runs, on a light card, with pictures from other sites held
 * back until asked for.
 */
function HtmlFrame({ message }: { message: MessageView }) {
    const [pictures, setPictures] = useState(false);
    const frame = useRef<HTMLIFrameElement>(null);

    const fit = () => {
        const element = frame.current;
        const document = element?.contentDocument;
        if (element && document?.documentElement) {
            element.style.height = `${document.documentElement.scrollHeight}px`;
        }
    };

    useEffect(() => {
        window.addEventListener("resize", fit);
        return () => window.removeEventListener("resize", fit);
    }, []);

    return (
        <>
            {message.remote && !pictures && (
                <Notice
                    tone="quiet"
                    text={messages.mail.pictures}
                    action={
                        <TextButton
                            label={messages.mail.showPictures}
                            onClick={() => setPictures(true)}
                        />
                    }
                />
            )}
            <iframe
                ref={frame}
                className={styles.html}
                title={message.subject || messages.mail.noSubject}
                sandbox="allow-same-origin allow-popups allow-popups-to-escape-sandbox"
                src={htmlUrl(message.id, pictures)}
                onLoad={fit}
            />
        </>
    );
}

/**
 * The people an email went to, besides its sender, with the user first as "you".
 */
const othersOf = (message: MessageView, me: string) => {
    const people = [...message.to, ...message.cc].filter(
        (person) => person.address !== message.from.address,
    );
    if (people.length < 2) return [];
    return people
        .map((person) =>
            person.address === me ? "you" : person.name || person.address,
        )
        .sort((a, b) => (a === "you" ? -1 : b === "you" ? 1 : 0));
};

/**
 * What a card about a person keeps clear of: the header of the message of
 * a name, with who else it went to, or the avatar.
 */
const placeOf = (element: HTMLElement) =>
    element.closest<HTMLElement>("header") ?? element;

/**
 * A name or an avatar, which tells of its person when pointed at or
 * pressed, or plain text when nobody listens.
 */
function About({
    className,
    person,
    label,
    onPerson,
    onPersonLeave,
    children,
}: {
    className: string;
    person: Person;
    label?: string;
    onPerson?: Props["onPerson"];
    onPersonLeave?: Props["onPersonLeave"];
    children: ReactNode;
}) {
    if (!onPerson) return <span className={className}>{children}</span>;
    return (
        <button
            type="button"
            className={className}
            aria-label={label}
            onPointerEnter={(event) => {
                if (event.pointerType === "mouse") {
                    onPerson(person, placeOf(event.currentTarget), false);
                }
            }}
            onPointerLeave={() => onPersonLeave?.()}
            onClick={(event) =>
                onPerson(person, placeOf(event.currentTarget), true)
            }
        >
            {children}
        </button>
    );
}

/**
 * An open conversation: its subject, whether its sender is verified, and
 * all its messages, the oldest first, with their files.
 */
export function Conversation({
    conversation,
    me,
    now,
    info,
    onInfo,
    onRaw,
    onPreview,
    after,
    pending = [],
    onEditAgain,
    onEarlier,
    onPerson,
    onPersonLeave,
}: Props) {
    const subject =
        conversation.messages.at(-1)?.subject || messages.mail.noSubject;
    const checked = checkedOf(conversation, me.address);
    const verdict = verdictOf(checked);

    // Say where an email the user sent stands, instead of who sent it
    const newest = conversation.messages.at(-1);
    const sent =
        newest?.from.address === me.address && newest.deliveries.length > 0
            ? newest
            : undefined;
    const state = sent ? summaryOf(sent.deliveries) : undefined;
    const waiting = sent?.deliveries.find(
        (delivery) => delivery.state === state,
    );
    const shown = pending.filter(
        (each) =>
            !conversation.messages.some((message) => message.id === each.id),
    );

    return (
        <div className={styles.conversation}>
            <h2 className={styles.subject}>{subject}</h2>
            {sent && state && (
                <span
                    className={`${styles.verdict} ${state === "failed" ? styles.failed : ""}`}
                >
                    <TextButton
                        icon={STATE_ICONS[state]}
                        label={messages.delivery.states[state]}
                        pressed={info}
                        onClick={onInfo}
                    />
                </span>
            )}
            {sent && waiting && state === "retrying" && (
                <Notice
                    tone="wait"
                    text={`${waiting.reason}. ${messages.delivery.nextTry(waiting.next_try, waiting.give_up, now)}`}
                />
            )}
            {sent && waiting && state === "failed" && (
                <Notice
                    text={waiting.reason}
                    action={
                        onEditAgain && (
                            <TextButton
                                label={messages.delivery.editAgain}
                                onClick={() => onEditAgain(sent)}
                            />
                        )
                    }
                />
            )}
            {info && sent && (
                <SentDetails
                    message={sent}
                    me={me.address}
                    now={now}
                    onRaw={() => onRaw(sent)}
                />
            )}
            {!sent && checked && (
                <span
                    className={`${styles.verdict} ${verdict === "failed" ? styles.failed : ""}`}
                >
                    <TextButton
                        icon={
                            verdict === "verified"
                                ? "read"
                                : verdict === "failed"
                                  ? "close"
                                  : "warning"
                        }
                        label={
                            verdict === "verified"
                                ? messages.mail.verified
                                : messages.mail.notVerified
                        }
                        pressed={info}
                        onClick={onInfo}
                    />
                </span>
            )}
            {!sent && verdict === "failed" && (
                <Notice text={messages.mail.failedChecks} />
            )}
            {info && !sent && checked && (
                <DeliveryDetails
                    message={checked}
                    onRaw={() => onRaw(checked)}
                />
            )}
            {conversation.earlier > 0 && onEarlier && (
                <div className={styles.earlier}>
                    <TextButton
                        icon="up"
                        label={messages.mail.earlier(conversation.earlier)}
                        onClick={onEarlier}
                    />
                </div>
            )}
            {conversation.messages.map((message) => {
                const own = message.from.address === me.address;
                const others = own ? [] : othersOf(message, me.address);
                const person = own ? me : message.from;
                const name = own
                    ? messages.mail.you
                    : message.from.name || message.from.address;
                return (
                    <section key={message.id} className={styles.message}>
                        <About
                            className={styles.avatar}
                            person={person}
                            label={messages.person.label(name)}
                            onPerson={onPerson}
                            onPersonLeave={onPersonLeave}
                        >
                            <Avatar
                                name={own ? me.name : message.from.name}
                                address={message.from.address}
                                own={own}
                            />
                        </About>
                        <div className={styles.body}>
                            <header>
                                <b>
                                    <About
                                        className={styles.who}
                                        person={person}
                                        onPerson={onPerson}
                                        onPersonLeave={onPersonLeave}
                                    >
                                        {name}
                                    </About>
                                    {others.length > 0 && (
                                        <small>
                                            {messages.mail.to(others)}
                                        </small>
                                    )}
                                </b>
                                <time>
                                    {messages.mail.messageTime(
                                        message.date,
                                        now,
                                    )}
                                </time>
                            </header>
                            {message.html ? (
                                <HtmlFrame message={message} />
                            ) : (
                                message.text
                                    .trim()
                                    .split(/\n\s*\n/)
                                    .map((paragraph, index) => (
                                        <p key={index}>{paragraph}</p>
                                    ))
                            )}
                            {message.attachments.length > 0 && (
                                <div className={styles.files}>
                                    {message.attachments.map((file) => (
                                        <FileChip
                                            key={file.index}
                                            name={file.name}
                                            size={messages.mail.files.size(
                                                file.size,
                                            )}
                                            href={fileUrl(
                                                message.id,
                                                file.index,
                                                !OPENS.includes(
                                                    file.content_type,
                                                ),
                                            )}
                                            opens={OPENS.includes(
                                                file.content_type,
                                            )}
                                            thumbnail={
                                                file.image
                                                    ? fileUrl(
                                                          message.id,
                                                          file.index,
                                                      )
                                                    : undefined
                                            }
                                            onPreview={() =>
                                                onPreview(message, file)
                                            }
                                        />
                                    ))}
                                </div>
                            )}
                        </div>
                    </section>
                );
            })}
            {shown.map((each) => (
                <section key={each.id} className={styles.message}>
                    <span className={styles.avatar}>
                        <Avatar name={me.name} address={me.address} own />
                    </span>
                    <div className={styles.body}>
                        <header>
                            <b>{messages.mail.you}</b>
                            <time>{messages.mail.justNow}</time>
                        </header>
                        {each.body
                            .trim()
                            .split(/\n\s*\n/)
                            .map((paragraph, index) => (
                                <p key={index}>{paragraph}</p>
                            ))}
                    </div>
                </section>
            ))}
            {after}
        </div>
    );
}
