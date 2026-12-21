import { messages } from "../../../strings/messages";
import { IconButton } from "../../atoms/IconButton/IconButton";
import { TextButton } from "../../atoms/TextButton/TextButton";
import styles from "./MessageToolbar.module.css";

type Props = {
    /**
     * Shows the way back to the list, which Split has no need of.
     */
    back: boolean;
    unread: boolean;
    starred: boolean;
    /**
     * Where the open conversation is in the list, when it is in it.
     */
    position?: { index: number; total: number };
    onBack: () => void;
    onArchive: () => void;
    onLater: () => void;
    onRead: () => void;
    onStar: () => void;
    onTrash: () => void;
    onPrevious: () => void;
    onNext: () => void;
    onReply: () => void;
};

/**
 * The actions on the open conversation, and the way to the ones next to it.
 */
export function MessageToolbar({
    back,
    unread,
    starred,
    position,
    onBack,
    onArchive,
    onLater,
    onRead,
    onStar,
    onTrash,
    onPrevious,
    onNext,
    onReply,
}: Props) {
    const words = messages.mail.toolbar;
    return (
        <div className={styles.bar} role="toolbar" aria-label={words.label}>
            {back && (
                <IconButton icon="back" label={words.back} onClick={onBack} />
            )}
            <IconButton
                icon="archive"
                label={words.archive}
                onClick={onArchive}
            />
            <IconButton icon="later" label={words.later} onClick={onLater} />
            <IconButton
                icon={unread ? "read" : "unread"}
                label={unread ? words.read : words.unread}
                onClick={onRead}
            />
            <IconButton
                icon="star"
                label={words.star}
                pressed={starred}
                onClick={onStar}
            />
            <IconButton icon="trash" label={words.trash} onClick={onTrash} />
            <span className={styles.space} />
            {position && (
                <>
                    <span className={styles.position}>
                        {words.position(position.index, position.total)}
                    </span>
                    <IconButton
                        icon="up"
                        label={words.previous}
                        onClick={onPrevious}
                    />
                    <IconButton
                        icon="down"
                        label={words.next}
                        onClick={onNext}
                    />
                </>
            )}
            <span className={styles.reply}>
                <TextButton
                    label={words.reply}
                    icon="reply"
                    onClick={onReply}
                />
            </span>
        </div>
    );
}
