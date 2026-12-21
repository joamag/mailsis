import type { ReactNode } from "react";
import { Icon } from "../../atoms/Icon/Icon";
import { IconButton } from "../../atoms/IconButton/IconButton";
import styles from "./MessageRow.module.css";

/**
 * How a row is laid out: one line in List, two lines in Split, and the
 * subject alone in Focus.
 */
export type RowLayout = "list" | "split" | "focus";

type Props = {
    layout: RowLayout;
    /**
     * Who the conversation is with.
     */
    who: string;
    subject: string;
    preview: string;
    time: string;
    unread: boolean;
    starred: boolean;
    files: boolean;
    /**
     * Whether it is the chosen row, under the highlight.
     */
    chosen: boolean;
    /**
     * Draws the star at its start, as List does with the sidebar.
     */
    star?: boolean;
    /**
     * Whether it just came in, and slides in.
     */
    fresh?: boolean;
    /**
     * What stands before the subject, such as where a sent email is.
     */
    badge?: ReactNode;
    /**
     * What the hidden button that opens it says to screen readers.
     */
    label: string;
    labels: {
        star: string;
        archive: string;
        later: string;
        read: string;
    };
    onOpen: () => void;
    onStar: () => void;
    onArchive: () => void;
    onLater: () => void;
    onRead: () => void;
};

/**
 * A row of the list: an unread dot, the sender, the subject and a preview
 * in grey, a clip when there are files, and the time. Pointing at it in
 * List shows its actions in the place of the time.
 */
export function MessageRow({
    layout,
    who,
    subject,
    preview,
    time,
    unread,
    starred,
    files,
    chosen,
    star = false,
    fresh = false,
    badge,
    label,
    labels,
    onOpen,
    onStar,
    onArchive,
    onLater,
    onRead,
}: Props) {
    const classNames = [styles.row, styles[layout]];
    if (unread) classNames.push(styles.unread);
    if (chosen) classNames.push(styles.chosen);
    if (star) classNames.push(styles.starred);
    if (fresh) classNames.push(styles.fresh);

    return (
        <div className={classNames.join(" ")}>
            <button
                type="button"
                className={styles.hit}
                aria-label={label}
                aria-current={chosen || undefined}
                onClick={onOpen}
            />
            {star && (
                <span className={styles.star}>
                    <IconButton
                        icon="star"
                        label={labels.star}
                        pressed={starred}
                        onClick={onStar}
                    />
                </span>
            )}
            <b className={styles.who}>{who}</b>
            <span className={styles.text}>
                {badge}
                <b>{subject}</b> <span>{preview}</span>
            </span>
            {files && (
                <span className={styles.clip}>
                    <Icon name="attachment" />
                </span>
            )}
            <time className={styles.time}>{time}</time>
            {layout === "list" && (
                <span className={styles.tools}>
                    <IconButton
                        icon="archive"
                        label={labels.archive}
                        onClick={onArchive}
                    />
                    <IconButton
                        icon="later"
                        label={labels.later}
                        onClick={onLater}
                    />
                    <IconButton
                        icon="unread"
                        label={labels.read}
                        onClick={onRead}
                    />
                </span>
            )}
        </div>
    );
}
