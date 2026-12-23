import type { Ref } from "react";
import { Icon } from "../Icon/Icon";
import type { IconName } from "../Icon/Icon";
import styles from "./IconButton.module.css";

type Props = {
    icon: IconName;
    /**
     * What the button does, for screen readers and as its tooltip.
     */
    label: string;
    /**
     * Whether the button stands for something that is on, such as a star.
     */
    pressed?: boolean;
    onClick?: () => void;
    ref?: Ref<HTMLButtonElement>;
};

/**
 * Button that is only an icon, named for screen readers.
 */
export function IconButton({ icon, label, pressed, onClick, ref }: Props) {
    const classNames = [styles.button];
    if (pressed) classNames.push(styles.pressed);

    return (
        <button
            ref={ref}
            type="button"
            className={classNames.join(" ")}
            aria-label={label}
            aria-pressed={pressed}
            title={label}
            onClick={onClick}
        >
            <Icon name={icon} />
        </button>
    );
}
