import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { fileUrl, htmlUrl } from "../../../api/client";
import type {
    ConversationView,
    FileView,
    MessageView,
} from "../../../api/types";
import { messages } from "../../../strings/messages";
import { Avatar } from "../../atoms/Avatar/Avatar";
import { TextButton } from "../../atoms/TextButton/TextButton";
import { FileChip } from "../../molecules/FileChip/FileChip";
import { Notice } from "../../molecules/Notice/Notice";
import { DeliveryDetails } from "../DeliveryDetails/DeliveryDetails";
import styles from "./Conversation.module.css";

/**
 * Types of files that open in a new tab, rather than downloading.
 */
const OPENS = ["application/pdf"];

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
}: Props) {
    const subject =
        conversation.messages.at(-1)?.subject || messages.mail.noSubject;
    const checked = checkedOf(conversation, me.address);
    const verdict = verdictOf(checked);

    return (
        <div className={styles.conversation}>
            <h2 className={styles.subject}>{subject}</h2>
            {checked && (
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
            {verdict === "failed" && (
                <Notice text={messages.mail.failedChecks} />
            )}
            {info && checked && (
                <DeliveryDetails
                    message={checked}
                    onRaw={() => onRaw(checked)}
                />
            )}
            {conversation.messages.map((message) => {
                const own = message.from.address === me.address;
                const others = own ? [] : othersOf(message, me.address);
                return (
                    <section key={message.id} className={styles.message}>
                        <span className={styles.avatar}>
                            <Avatar
                                name={own ? me.name : message.from.name}
                                address={message.from.address}
                                own={own}
                            />
                        </span>
                        <div className={styles.body}>
                            <header>
                                <b>
                                    {own
                                        ? messages.mail.you
                                        : message.from.name ||
                                          message.from.address}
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
            {after}
        </div>
    );
}
