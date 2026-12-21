import type { Ref } from "react";
import type { View } from "../../../state/preferences";
import { messages } from "../../../strings/messages";
import { IconButton } from "../../atoms/IconButton/IconButton";
import { Logo } from "../../atoms/Logo/Logo";
import { SearchField } from "../../molecules/SearchField/SearchField";
import { ViewSwitch } from "../../molecules/ViewSwitch/ViewSwitch";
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
    onSidebar: () => void;
    onView: (view: View) => void;
    onSearch: (query: string) => void;
    onClearSearch: () => void;
};

/**
 * The header with the sidebar: the menu button, the logo, the search field
 * and the view switch.
 */
export function Header({
    view,
    sided,
    narrow,
    query,
    searchRef,
    onSidebar,
    onView,
    onSearch,
    onClearSearch,
}: Props) {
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
            <ViewSwitch
                view={view}
                narrow={narrow}
                labels={messages.mail.views}
                keys={{ list: "1", split: "2", focus: "3" }}
                groupLabel={messages.mail.views.label}
                onChange={onView}
            />
        </header>
    );
}
