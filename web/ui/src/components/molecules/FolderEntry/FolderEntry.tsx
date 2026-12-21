import { Icon } from "../../atoms/Icon/Icon";
import type { IconName } from "../../atoms/Icon/Icon";
import { TypeDot } from "../../atoms/TypeDot/TypeDot";
import styles from "./FolderEntry.module.css";

type Props = {
    label: string;
    /**
     * The icon of a folder, or the square of a type.
     */
    icon?: IconName;
    kind?: "people" | "receipts" | "alerts" | "reading";
    /**
     * Unread conversations, shown when there are any.
     */
    count?: number;
    /**
     * How the count is said to screen readers, such as "4 unread".
     */
    countLabel?: (count: number) => string;
    /**
     * Whether it is where the user is.
     */
    chosen?: boolean;
    onClick: () => void;
};

/**
 * A folder or a type, in the sidebar or the folder menu, with its unread count.
 */
export function FolderEntry({
    label,
    icon,
    kind,
    count,
    countLabel,
    chosen = false,
    onClick,
}: Props) {
    const classNames = [styles.entry];
    if (chosen) classNames.push(styles.chosen);

    return (
        <button
            type="button"
            className={classNames.join(" ")}
            aria-current={chosen || undefined}
            aria-label={
                count && countLabel
                    ? `${label}, ${countLabel(count)}`
                    : undefined
            }
            onClick={onClick}
        >
            {icon && <Icon name={icon} />}
            {kind && <TypeDot kind={kind} />}
            <span>{label}</span>
            {count ? <b>{count.toLocaleString("en")}</b> : null}
        </button>
    );
}
