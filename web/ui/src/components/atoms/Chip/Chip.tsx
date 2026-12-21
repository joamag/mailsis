import styles from "./Chip.module.css";

type Props = {
    label: string;
    /**
     * Plain for what is on its way, yellow for what waits, red for what failed.
     */
    tone?: "plain" | "wait" | "bad";
};

/**
 * A small word that tells where something stands, such as a sent email in the list.
 */
export function Chip({ label, tone = "plain" }: Props) {
    return <i className={`${styles.chip} ${styles[tone]}`}>{label}</i>;
}
