import type { Ref } from "react";
import { Icon } from "../Icon/Icon";
import type { IconName } from "../Icon/Icon";
import styles from "./Button.module.css";

type Props = {
    /**
     * Text of the button.
     */
    label: string;
    /**
     * Icon drawn after the text, such as the arrow of Send.
     */
    icon?: IconName;
    /**
     * Submits the form the button sits in, rather than doing nothing.
     */
    submit?: boolean;
    /**
     * Shows the button as the main action, but holds it back.
     */
    disabled?: boolean;
    /**
     * Keeps the text for screen readers only, for narrow windows.
     */
    compact?: boolean;
    onClick?: () => void;
    ref?: Ref<HTMLButtonElement>;
};

/**
 * Main button of a screen or a window, in the accent colour.
 */
export function Button({
    label,
    icon,
    submit = false,
    disabled = false,
    compact = false,
    onClick,
    ref,
}: Props) {
    const classNames = [styles.button];
    if (compact) classNames.push(styles.compact);

    return (
        <button
            ref={ref}
            type={submit ? "submit" : "button"}
            className={classNames.join(" ")}
            disabled={disabled}
            aria-label={compact ? label : undefined}
            onClick={onClick}
        >
            {!compact && <span>{label}</span>}
            {icon && <Icon name={icon} />}
        </button>
    );
}
