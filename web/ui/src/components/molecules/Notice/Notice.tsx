import type { ReactNode } from "react";
import { Icon } from "../../atoms/Icon/Icon";
import styles from "./Notice.module.css";

type Props = {
    text: string;
    /**
     * Red for what went wrong, yellow for what is waiting, and quiet for
     * what is only worth knowing.
     */
    tone?: "bad" | "wait" | "quiet";
    /**
     * What can be done about it.
     */
    action?: ReactNode;
};

/**
 * A notice over an email, such as a sender that failed the checks.
 */
export function Notice({ text, tone = "bad", action }: Props) {
    return (
        <p className={`${styles.notice} ${styles[tone]}`} role="note">
            {tone !== "quiet" && <Icon name="warning" />}
            <span>{text}</span>
            {action}
        </p>
    );
}
