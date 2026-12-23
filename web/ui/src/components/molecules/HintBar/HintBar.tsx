import { KeyHint } from "../../atoms/KeyHint/KeyHint";
import styles from "./HintBar.module.css";

type Props = {
    /**
     * The keys, each with what it does.
     */
    hints: readonly (readonly [string, string])[];
    label: string;
};

/**
 * The keys along the bottom of Focus, each with what it does.
 */
export function HintBar({ hints, label }: Props) {
    return (
        <p className={styles.hints} aria-label={label}>
            {hints.map(([key, text]) => (
                <span key={key}>
                    <KeyHint keys={key} />
                    {text}
                </span>
            ))}
        </p>
    );
}
