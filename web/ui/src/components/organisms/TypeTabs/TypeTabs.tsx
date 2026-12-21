import type { Folder, Kind, UnreadCounts } from "../../../api/types";
import { KINDS } from "../../../state/mail";
import { messages } from "../../../strings/messages";
import { IconButton } from "../../atoms/IconButton/IconButton";
import styles from "./TypeTabs.module.css";

type Props = {
    folder: Folder;
    kind?: Kind;
    query: string;
    counts: UnreadCounts;
    onKind: (kind?: Kind) => void;
    onClearSearch: () => void;
};

/**
 * The types of the inbox as tabs along the header, without the sidebar,
 * with their unread counts. A search shows instead what is searched, with
 * a way to clear it, and other folders show nothing.
 */
export function TypeTabs({
    folder,
    kind,
    query,
    counts,
    onKind,
    onClearSearch,
}: Props) {
    const tabs: [Kind | undefined, string][] = [
        [undefined, messages.mail.all],
        ...KINDS.map((each): [Kind, string] => [
            each,
            messages.mail.kinds[each],
        ]),
    ];

    return (
        <nav className={styles.tabs} aria-label={messages.mail.types}>
            {query ? (
                <p className={styles.chip}>
                    {messages.mail.emailsWith(query)}
                    <IconButton
                        icon="close"
                        label={messages.mail.clearSearch}
                        onClick={onClearSearch}
                    />
                </p>
            ) : (
                folder === "inbox" &&
                tabs.map(([each, label]) => {
                    const count = each
                        ? counts.kinds[each]
                        : counts.folders.inbox;
                    return (
                        <button
                            key={label}
                            type="button"
                            className={styles.tab}
                            aria-current={each === kind || undefined}
                            onClick={() => onKind(each)}
                        >
                            {label}
                            {!!count && (
                                <b
                                    aria-label={messages.mail.unreadCount(
                                        count,
                                    )}
                                >
                                    {count.toLocaleString("en")}
                                </b>
                            )}
                        </button>
                    );
                })
            )}
        </nav>
    );
}
