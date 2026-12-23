import type { Ref } from "react";
import { Icon } from "../Icon/Icon";
import type { IconName } from "../Icon/Icon";
import styles from "./TextButton.module.css";

type Props = {
    label: string;
    /**
     * Icon drawn before the text.
     */
    icon?: IconName;
    /**
     * Name for screen readers, when the text alone doesn't say enough.
     */
    description?: string;
    /**
     * Whether the button stands for something that is on, such as Show.
     */
    pressed?: boolean;
    onClick?: () => void;
    ref?: Ref<HTMLButtonElement>;
};

/**
 * Button that is only its text, in the colour of links.
 */
export function TextButton({
    label,
    icon,
    description,
    pressed,
    onClick,
    ref,
}: Props) {
    return (
        <button
            ref={ref}
            type="button"
            className={styles.button}
            aria-label={description}
            aria-pressed={pressed}
            onClick={onClick}
        >
            {icon && <Icon name={icon} />}
            <span>{label}</span>
        </button>
    );
}
