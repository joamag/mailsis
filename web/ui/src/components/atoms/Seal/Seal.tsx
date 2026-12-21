import styles from "./Seal.module.css";

type Props = {
    /**
     * The check, such as SPF, DKIM or DMARC.
     */
    name: string;
    passed: boolean;
    /**
     * The word that says how it went, such as "passed".
     */
    result: string;
};

/**
 * The result of a sender check, green when it passed and red when it
 * didn't, with the word that says so.
 */
export function Seal({ name, passed, result }: Props) {
    return (
        <span
            className={`${styles.seal} ${passed ? styles.passed : styles.failed}`}
        >
            {name}
            <em>{result}</em>
        </span>
    );
}
