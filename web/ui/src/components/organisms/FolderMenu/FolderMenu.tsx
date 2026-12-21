import { useEffect, useRef, useState } from "react";
import type { Folder, UnreadCounts } from "../../../api/types";
import { FOLDERS, FOLDER_ICONS } from "../../../state/mail";
import { messages } from "../../../strings/messages";
import { Balloon } from "../../atoms/Balloon/Balloon";
import { Icon } from "../../atoms/Icon/Icon";
import { FolderEntry } from "../../molecules/FolderEntry/FolderEntry";
import styles from "./FolderMenu.module.css";

type Props = {
    folder: Folder;
    /**
     * Whether a type of the inbox or a search is shown, in which case no
     * folder of the menu is chosen.
     */
    chosen: boolean;
    counts: UnreadCounts;
    dark: boolean;
    onFolder: (folder: Folder) => void;
    onTheme: () => void;
    onSignOut: () => void;
};

/**
 * The folders without the sidebar: the balloon with the name of the folder,
 * which opens a menu with the folders, the theme and Sign out. A press
 * outside or `Esc` closes it.
 */
export function FolderMenu({
    folder,
    chosen,
    counts,
    dark,
    onFolder,
    onTheme,
    onSignOut,
}: Props) {
    const [open, setOpen] = useState(false);
    const menu = useRef<HTMLDivElement>(null);
    const name = messages.mail.folders[folder];

    // While open, a press elsewhere closes it, and so does Esc before anything else
    useEffect(() => {
        if (!open) return;
        const press = (event: PointerEvent) => {
            if (!menu.current?.contains(event.target as Node)) setOpen(false);
        };
        const key = (event: KeyboardEvent) => {
            if (event.key !== "Escape") return;
            event.preventDefault();
            setOpen(false);
        };
        document.addEventListener("pointerdown", press);
        window.addEventListener("keydown", key, true);
        return () => {
            document.removeEventListener("pointerdown", press);
            window.removeEventListener("keydown", key, true);
        };
    }, [open]);

    /**
     * Does what an entry stands for, and closes the menu.
     */
    const choose = (action: () => void) => () => {
        setOpen(false);
        action();
    };

    return (
        <div ref={menu} className={styles.fold}>
            <button
                type="button"
                className={styles.button}
                aria-expanded={open}
                aria-label={messages.mail.folderMenu(name)}
                onClick={() => setOpen(!open)}
            >
                <span className={styles.mark}>
                    <Balloon mark />
                </span>
                <b>{name}</b>
                <Icon name="down" />
            </button>
            {open && (
                <div className={styles.menu}>
                    {FOLDERS.map((each) => (
                        <FolderEntry
                            key={each}
                            label={messages.mail.folders[each]}
                            icon={FOLDER_ICONS[each]}
                            count={
                                each === "inbox"
                                    ? counts.folders.inbox
                                    : undefined
                            }
                            countLabel={messages.mail.unreadCount}
                            chosen={chosen && folder === each}
                            onClick={choose(() => onFolder(each))}
                        />
                    ))}
                    <hr />
                    <FolderEntry
                        label={messages.mail.theme(dark)}
                        icon="theme"
                        onClick={choose(onTheme)}
                    />
                    <FolderEntry
                        label={messages.mail.signOut}
                        icon="signOut"
                        onClick={choose(onSignOut)}
                    />
                </div>
            )}
        </div>
    );
}
