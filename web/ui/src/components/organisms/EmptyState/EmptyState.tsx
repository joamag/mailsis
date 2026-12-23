import { Balloon } from "../../atoms/Balloon/Balloon";
import styles from "./EmptyState.module.css";

type Props = {
    title: string;
    text: string;
    /**
     * Whether the balloon naps, as it does over an empty folder.
     */
    asleep?: boolean;
};

/**
 * What an empty folder or a search with no results shows: the balloon,
 * asleep with its burner turned down when there is nothing left.
 */
export function EmptyState({ title, text, asleep = true }: Props) {
    return (
        <div className={styles.empty}>
            <span className={styles.balloon}>
                <Balloon mood={asleep ? "asleep" : "rest"} />
            </span>
            <h3>{title}</h3>
            <p>{text}</p>
        </div>
    );
}
