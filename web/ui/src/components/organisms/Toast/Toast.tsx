import styles from "./Toast.module.css";

type Props = {
    text: string;
    /**
     * Undoes what the toast tells of, where it can be undone.
     */
    onUndo?: () => void;
    undoLabel: string;
};

/**
 * A short word on what was just done, at the bottom left, announced to
 * screen readers, with Undo where it can be undone.
 */
export function Toast({ text, onUndo, undoLabel }: Props) {
    return (
        <div className={styles.toast} role="status">
            <span>{text}</span>
            {onUndo && (
                <button type="button" onClick={onUndo}>
                    {undoLabel}
                </button>
            )}
        </div>
    );
}
