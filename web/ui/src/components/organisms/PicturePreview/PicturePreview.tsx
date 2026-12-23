import { useEffect, useRef } from "react";
import { messages } from "../../../strings/messages";
import { Button } from "../../atoms/Button/Button";
import styles from "./PicturePreview.module.css";

type Props = {
    name: string;
    src: string;
    /**
     * Where the picture downloads from.
     */
    download: string;
    onClose: () => void;
};

/**
 * A picture attached to an email, large, over the window, with Download.
 */
export function PicturePreview({ name, src, download, onClose }: Props) {
    const close = useRef<HTMLButtonElement>(null);

    useEffect(() => {
        close.current?.focus();
    }, []);

    return (
        <div
            className={styles.preview}
            role="dialog"
            aria-modal="true"
            aria-label={messages.mail.files.preview(name)}
        >
            <div className={styles.veil} onClick={onClose} aria-hidden="true" />
            <header>
                <h2>{name}</h2>
                <a className={styles.download} href={download} download={name}>
                    {messages.mail.files.download}
                </a>
                <Button
                    ref={close}
                    label={messages.mail.files.close}
                    onClick={onClose}
                />
            </header>
            <img src={src} alt={name} />
        </div>
    );
}
