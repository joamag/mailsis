import { useLayoutEffect, useRef } from "react";
import type { ReactNode } from "react";
import styles from "./MailTemplate.module.css";

type Props = {
    view: "list" | "split" | "focus";
    /**
     * Whether the sidebar shows.
     */
    sided: boolean;
    /**
     * Whether a conversation is open over the list, in List and Focus.
     */
    reading: boolean;
    header: ReactNode;
    sidebar?: ReactNode;
    list: ReactNode;
    toolbar?: ReactNode;
    /**
     * What the reading pane shows.
     */
    mail: ReactNode;
    /**
     * Names what the reading pane shows, so that another conversation
     * starts at the top while the same one keeps its scroll.
     */
    mailKey?: string | null;
    listLabel: string;
    readingLabel: string;
    /**
     * The keys along the bottom, in Focus.
     */
    hints?: ReactNode;
    toast?: ReactNode;
    overlays?: ReactNode;
};

/**
 * The mailbox: a header, an optional sidebar, and a stage that holds the
 * list and the open email. Both are always there, and the views only decide
 * where they stand, so that nothing closes, reloads or loses its place.
 */
export function MailTemplate({
    view,
    sided,
    reading,
    header,
    sidebar,
    list,
    toolbar,
    mail,
    mailKey,
    listLabel,
    readingLabel,
    hints,
    toast,
    overlays,
}: Props) {
    const scroller = useRef<HTMLDivElement>(null);

    // Another conversation starts at the top
    useLayoutEffect(() => {
        if (scroller.current) scroller.current.scrollTop = 0;
    }, [mailKey]);

    const classNames = [styles.app, styles[view]];
    if (sided) classNames.push(styles.sided);
    if (reading) classNames.push(styles.reading);

    return (
        <div className={classNames.join(" ")} data-view={view}>
            {header}
            <div className={styles.frame}>
                {sided && sidebar}
                <main className={styles.stage}>
                    <section
                        className={styles.list}
                        aria-label={listLabel}
                        hidden={view !== "split" && reading}
                    >
                        {list}
                    </section>
                    <article
                        className={styles.read}
                        data-motion="read"
                        aria-label={readingLabel}
                        hidden={view !== "split" && !reading}
                    >
                        {toolbar}
                        <div
                            ref={scroller}
                            className={styles.mail}
                            tabIndex={-1}
                        >
                            {mail}
                        </div>
                    </article>
                </main>
            </div>
            {hints}
            {toast}
            {overlays}
        </div>
    );
}
