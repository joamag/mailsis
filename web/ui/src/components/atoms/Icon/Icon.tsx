import styles from "./Icon.module.css";

/**
 * Icons the app can draw.
 */
export type IconName =
    | "search"
    | "star"
    | "archive"
    | "later"
    | "attachment"
    | "reply"
    | "replyAll"
    | "forward"
    | "external"
    | "send"
    | "close"
    | "minimise"
    | "maximise"
    | "back"
    | "inbox"
    | "sent"
    | "trash"
    | "compose"
    | "read"
    | "unread"
    | "menu"
    | "list"
    | "split"
    | "focus"
    | "up"
    | "down"
    | "signOut"
    | "theme"
    | "file"
    | "download"
    | "copy"
    | "raw"
    | "warning";

/**
 * Every icon is a line on a grid of 24, in the colour of the text around it.
 */
const PATHS: Record<IconName, string> = {
    search: "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM20 20l-4-4",
    star: "M12 4l2.5 5.1 5.6.8-4 4 .9 5.6-5-2.7-5 2.7.9-5.6-4-4 5.6-.8z",
    archive: "M4 5h16v4H4zM6 9v10h12V9M10 13h4",
    later: "M12 20a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM12 8v4l3 2",
    attachment:
        "M19 11l-7.5 7.5a4 4 0 0 1-6-6L13 5a2.8 2.8 0 0 1 4 4l-7.3 7.3a1.3 1.3 0 0 1-2-2L14 8",
    reply: "M10 7L5 12l5 5M5 12h9a5 5 0 0 1 5 5v1",
    replyAll: "M8 7l-5 5 5 5M13 7l-5 5 5 5M8 12h7a5 5 0 0 1 5 5v1",
    forward: "M14 7l5 5-5 5M19 12h-9a5 5 0 0 0-5 5v1",
    external:
        "M14 4h6v6M20 4l-8 8M18 13v5a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h5",
    send: "M5 12h14M13 6l6 6-6 6",
    close: "M6 6l12 12M18 6L6 18",
    minimise: "M6 18h12",
    maximise: "M14 5h5v5M10 19H5v-5M19 5l-6 6M5 19l6-6",
    back: "M14 6l-6 6 6 6",
    inbox: "M4 13l3-8h10l3 8v6H4zM4 13h5l1 2h4l1-2h5",
    sent: "M4 12l16-7-6 15-3-6z",
    trash: "M5 7h14M9 7V4h6v3M7 7l1 13h8l1-13",
    compose: "M5 19l1-4L16 5l3 3L9 18z",
    read: "M5 12l5 5 9-10",
    unread: "M4 7h16v11H4zM4 7l8 6 8-6",
    menu: "M4 7h16M4 12h16M4 17h16",
    list: "M4 7h16M4 12h16M4 17h16",
    split: "M4 5h16v14H4zM11 5v14",
    focus: "M7 5h10v14H7zM10 9h4M10 12h4",
    up: "M7 14l5-5 5 5",
    down: "M7 10l5 5 5-5",
    signOut: "M10 5H5v14h5M14 8l4 4-4 4M18 12H9",
    theme: "M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l2-2",
    file: "M7 3h7l5 5v13H7zM14 3v5h5",
    download: "M12 4v11M7 10l5 5 5-5M5 20h14",
    copy: "M9 9h10v10H9zM5 15V5h10",
    raw: "M8 8l-4 4 4 4M16 8l4 4-4 4M14 5l-4 14",
    warning: "M12 4l9 16H3zM12 10v4M12 17v.01",
};

type Props = {
    name: IconName;
};

/**
 * Icon, drawn as a line that takes the colour of the text around it.
 */
export function Icon({ name }: Props) {
    return (
        <svg className={styles.icon} aria-hidden="true" viewBox="0 0 24 24">
            <path d={PATHS[name]} />
        </svg>
    );
}
