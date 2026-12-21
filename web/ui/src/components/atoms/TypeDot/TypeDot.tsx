import styles from "./TypeDot.module.css";

type Props = {
    kind: "people" | "receipts" | "alerts" | "reading";
};

/**
 * The coloured square of a type of email.
 */
export function TypeDot({ kind }: Props) {
    return <i className={`${styles.dot} ${styles[kind]}`} aria-hidden="true" />;
}
