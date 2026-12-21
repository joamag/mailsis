import type { Ref } from "react";
import type { Folder, Kind, UnreadCounts } from "../../../api/types";
import type { View } from "../../../state/preferences";
import { messages } from "../../../strings/messages";
import { Button } from "../../atoms/Button/Button";
import { Icon } from "../../atoms/Icon/Icon";
import { IconButton } from "../../atoms/IconButton/IconButton";
import { KeyHint } from "../../atoms/KeyHint/KeyHint";
import { Logo } from "../../atoms/Logo/Logo";
import { SearchField } from "../../molecules/SearchField/SearchField";
import { ViewSwitch } from "../../molecules/ViewSwitch/ViewSwitch";
import { FolderMenu } from "../FolderMenu/FolderMenu";
import { TypeTabs } from "../TypeTabs/TypeTabs";
import styles from "./Header.module.css";

type Props = {
    view: View;
    /**
     * Whether the sidebar shows.
     */
    sided: boolean;
    /**
     * Whether the window is as narrow as a phone, which leaves Split out.
     */
    narrow: boolean;
    query: string;
    searchRef?: Ref<HTMLInputElement>;
    folder: Folder;
    kind?: Kind;
    counts: UnreadCounts;
    dark: boolean;
    onSidebar: () => void;
    onView: (view: View) => void;
    onSearch: (query: string) => void;
    onClearSearch: () => void;
    onFolder: (folder: Folder) => void;
    onKind: (kind?: Kind) => void;
    onTheme: () => void;
    onSignOut: () => void;
    onCommands: () => void;
    onCompose: () => void;
};

/**
 * The header. With the sidebar it holds the menu button, the logo, the
 * search field and the view switch. Without it, the balloon with the name
 * of the folder and its menu, the types as tabs, the view switch, Search,
 * which opens the command box, and Compose.
 */
export function Header({
    view,
    sided,
    narrow,
    query,
    searchRef,
    folder,
    kind,
    counts,
    dark,
    onSidebar,
    onView,
    onSearch,
    onClearSearch,
    onFolder,
    onKind,
    onTheme,
    onSignOut,
    onCommands,
    onCompose,
}: Props) {
    const switcher = (
        <ViewSwitch
            view={view}
            narrow={narrow}
            labels={messages.mail.views}
            keys={{ list: "1", split: "2", focus: "3" }}
            groupLabel={messages.mail.views.label}
            onChange={onView}
        />
    );

    return (
        <header className={styles.header}>
            {view !== "focus" && !narrow && (
                <span title={messages.mail.sidebarKey(sided)}>
                    <IconButton
                        icon="menu"
                        label={messages.mail.sidebar(sided)}
                        onClick={onSidebar}
                    />
                </span>
            )}
            {sided ? (
                <>
                    <span className={styles.logo}>
                        <Logo />
                    </span>
                    <SearchField
                        ref={searchRef}
                        value={query}
                        label={messages.mail.search}
                        placeholder={messages.mail.search}
                        onChange={onSearch}
                        onClear={onClearSearch}
                    />
                    <span className={styles.space} />
                    {switcher}
                </>
            ) : (
                <>
                    <FolderMenu
                        folder={folder}
                        chosen={!query && (folder !== "inbox" || !kind)}
                        counts={counts}
                        dark={dark}
                        onFolder={onFolder}
                        onTheme={onTheme}
                        onSignOut={onSignOut}
                    />
                    <TypeTabs
                        folder={folder}
                        kind={kind}
                        query={query}
                        counts={counts}
                        onKind={onKind}
                        onClearSearch={onClearSearch}
                    />
                    {switcher}
                    <button
                        type="button"
                        className={styles.commands}
                        aria-label={messages.mail.commandsLabel}
                        onClick={onCommands}
                    >
                        <Icon name="search" />
                        <span>{messages.mail.find}</span>
                        <KeyHint keys={messages.mail.commandsKey} />
                    </button>
                    <span className={styles.compose}>
                        <Button
                            label={messages.mail.compose}
                            icon="compose"
                            compact={narrow}
                            onClick={onCompose}
                        />
                    </span>
                </>
            )}
        </header>
    );
}
