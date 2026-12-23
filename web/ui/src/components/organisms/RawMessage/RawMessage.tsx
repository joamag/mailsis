import { useEffect, useRef, useState } from "react";
import { messages } from "../../../strings/messages";
import { Button } from "../../atoms/Button/Button";
import { TextButton } from "../../atoms/TextButton/TextButton";
import styles from "./RawMessage.module.css";

type Props = {
    subject: string;
    /**
     * The source as it is stored, once it came.
     */
    raw?: string;
    onClose: () => void;
};

/**
 * Writes the source of an email with the names of its headers marked.
 */
function Source({ raw }: { raw: string }) {
    const end = raw.search(/\r?\n\r?\n/);
    const head = end < 0 ? raw : raw.slice(0, end);
    const body = end < 0 ? "" : raw.slice(end);
    return (
        <>
            {head.split(/(\r?\n)/).map((line, index) => {
                const name = /^[A-Za-z0-9-]+:/.exec(line);
                return name ? (
                    <span key={index}>
                        <b>{name[0]}</b>
                        {line.slice(name[0].length)}
                    </span>
                ) : (
                    line
                );
            })}
            {body}
        </>
    );
}

/**
 * The raw message, over the whole window, with no animation: the subject,
 * the size in bytes, Copy, Close, and the source as it is stored.
 */
export function RawMessage({ subject, raw, onClose }: Props) {
    const [copied, setCopied] = useState<string>();
    const source = useRef<HTMLPreElement>(null);

    useEffect(() => {
        source.current?.focus();
    }, []);

    const copy = async () => {
        try {
            await navigator.clipboard.writeText(raw ?? "");
            setCopied(messages.mail.raw.copied);
        } catch {
            if (source.current)
                window.getSelection()?.selectAllChildren(source.current);
            setCopied(messages.mail.raw.selected);
        }
    };

    const size = raw === undefined ? 0 : new TextEncoder().encode(raw).length;

    return (
        <div
            className={styles.raw}
            role="dialog"
            aria-modal="true"
            aria-label={messages.mail.raw.label}
        >
            <header>
                <div>
                    <h2>{subject}</h2>
                    <p>
                        {raw === undefined
                            ? messages.mail.loading
                            : messages.mail.raw.size(size)}
                    </p>
                </div>
                <TextButton
                    label={copied ?? messages.mail.raw.copy}
                    onClick={copy}
                />
                <Button label={messages.mail.raw.close} onClick={onClose} />
            </header>
            <pre ref={source} tabIndex={0}>
                {raw !== undefined && <Source raw={raw} />}
            </pre>
        </div>
    );
}
