import styles from "./KeyHint.module.css";

type Props = {
    /**
     * The key, as it is written on the keyboard, such as `R` or `Ctrl K`.
     */
    keys: string;
};

/**
 * A key of the keyboard that does what it stands next to.
 */
export function KeyHint({ keys }: Props) {
    return <kbd className={styles.key}>{keys}</kbd>;
}
