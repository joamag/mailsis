import type { Folder, Kind, UnreadCounts } from "../../../api/types";
import { messages } from "../../../strings/messages";
import { Button } from "../../atoms/Button/Button";
import { FolderEntry } from "../../molecules/FolderEntry/FolderEntry";
import styles from "./Sidebar.module.css";

const FOLDERS: Folder[] = ["inbox", "later", "sent", "archive", "trash"];
const KINDS: Kind[] = ["people", "receipts", "alerts", "reading"];

type Props = {
    folder: Folder;
    kind?: Kind;
    /**
     * Whether a search is shown, in which case no folder is chosen.
     */
    searching: boolean;
    counts: UnreadCounts;
    dark: boolean;
    onCompose: () => void;
    onFolder: (folder: Folder) => void;
    onKind: (kind: Kind) => void;
    onTheme: () => void;
    onSignOut: () => void;
};

/**
 * The sidebar: a large Compose button, the folders, the types with their
 * squares, and at the bottom the theme and Sign out.
 */
export function Sidebar({
    folder,
    kind,
    searching,
    counts,
    dark,
    onCompose,
    onFolder,
    onKind,
    onTheme,
    onSignOut,
}: Props) {
    const icons = {
        inbox: "inbox",
        later: "later",
        sent: "sent",
        archive: "archive",
        trash: "trash",
    } as const;
    return (
        <nav className={styles.sidebar} aria-label={messages.mail.folderLabel}>
            <span className={styles.compose}>
                <Button
                    label={messages.mail.compose}
                    icon="compose"
                    onClick={onCompose}
                />
            </span>
            {FOLDERS.map((each) => (
                <FolderEntry
                    key={each}
                    label={messages.mail.folders[each]}
                    icon={icons[each]}
                    count={each === "inbox" ? counts.folders.inbox : undefined}
                    countLabel={messages.mail.unreadCount}
                    chosen={
                        !searching &&
                        folder === each &&
                        (each !== "inbox" || !kind)
                    }
                    onClick={() => onFolder(each)}
                />
            ))}
            <h3>{messages.mail.types}</h3>
            {KINDS.map((each) => (
                <FolderEntry
                    key={each}
                    label={messages.mail.kinds[each]}
                    kind={each}
                    count={counts.kinds[each]}
                    countLabel={messages.mail.unreadCount}
                    chosen={!searching && folder === "inbox" && kind === each}
                    onClick={() => onKind(each)}
                />
            ))}
            <span className={styles.space} />
            <FolderEntry
                label={messages.mail.theme(dark)}
                icon="theme"
                onClick={onTheme}
            />
            <FolderEntry
                label={messages.mail.signOut}
                icon="signOut"
                onClick={onSignOut}
            />
        </nav>
    );
}
