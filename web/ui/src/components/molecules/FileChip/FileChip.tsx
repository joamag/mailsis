import { Icon } from "../../atoms/Icon/Icon";
import styles from "./FileChip.module.css";

type Props = {
    name: string;
    size: string;
    /**
     * Where the file is served.
     */
    href: string;
    /**
     * Opens the file in a new tab, such as a PDF, rather than downloading it.
     */
    opens?: boolean;
    /**
     * Where a thumbnail of a picture is served, which then shows instead.
     */
    thumbnail?: string;
    /**
     * Shows a picture large, over the window.
     */
    onPreview?: () => void;
};

/**
 * A file attached to an email: its name and size, or a thumbnail of a picture.
 */
export function FileChip({
    name,
    size,
    href,
    opens = false,
    thumbnail,
    onPreview,
}: Props) {
    if (thumbnail) {
        return (
            <figure className={styles.picture}>
                <button type="button" onClick={onPreview} aria-label={name}>
                    <img src={thumbnail} alt="" loading="lazy" />
                </button>
                <figcaption>{name}</figcaption>
            </figure>
        );
    }
    return (
        <a
            className={styles.chip}
            href={href}
            target={opens ? "_blank" : undefined}
            rel={opens ? "noopener noreferrer" : undefined}
            download={opens ? undefined : name}
        >
            <Icon name="attachment" />
            <span>
                {name}
                <small>{size}</small>
            </span>
        </a>
    );
}
