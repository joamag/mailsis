import { useEffect, useRef, useState } from "react";
import type { KeyboardEvent, Ref } from "react";
import type { Draft, WindowState } from "../../../state/draft";
import { messages } from "../../../strings/messages";
import { Button } from "../../atoms/Button/Button";
import { IconButton } from "../../atoms/IconButton/IconButton";
import { TextButton } from "../../atoms/TextButton/TextButton";
import { Field } from "../../molecules/Field/Field";
import styles from "./ComposeWindow.module.css";

type Props = {
    draft: Draft;
    window: WindowState;
    invalid: boolean;
    /**
     * The id of the list of people the To field suggests.
     */
    people?: string;
    onChange: (change: Partial<Draft>) => void;
    onWindow: (window: WindowState) => void;
    onDiscard: () => void;
    onSend: () => void;
    onAttach: (files: File[]) => void;
    onDetach: (id: string) => void;
    ref?: Ref<HTMLElement>;
};

/**
 * Sends on Ctrl or Cmd and Enter, from any field.
 */
const sending = (event: KeyboardEvent, onSend: () => void) => {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
        event.preventDefault();
        onSend();
    }
};

/**
 * The compose window, docked at the bottom right in every view. It can be
 * minimised to its title, or maximised into the middle of the screen over
 * the app, dimmed and blurred, and keeps its text, cursor and undo history
 * through everything else that happens.
 */
export function ComposeWindow({
    draft,
    window,
    invalid,
    people,
    onChange,
    onWindow,
    onDiscard,
    onSend,
    onAttach,
    onDetach,
    ref,
}: Props) {
    const to = useRef<HTMLInputElement>(null);
    const body = useRef<HTMLTextAreaElement>(null);
    const picker = useRef<HTMLInputElement>(null);
    const [dragging, setDragging] = useState(false);
    const words = messages.compose;
    const small = window === "small";
    const big = window === "big";

    // The address takes the cursor when it was refused or is still empty
    useEffect(() => {
        if (invalid) to.current?.focus();
    }, [invalid]);

    const classNames = [styles.window];
    if (small) classNames.push(styles.small);
    if (big) classNames.push(styles.big);
    if (dragging) classNames.push(styles.dragging);

    return (
        <>
            {big && (
                <div
                    className={styles.veil}
                    aria-hidden="true"
                    onClick={() => onWindow("open")}
                />
            )}
            <section
                ref={ref}
                className={classNames.join(" ")}
                data-compose
                aria-label={words.label}
                onKeyDown={(event) => sending(event, onSend)}
                onDragOver={(event) => {
                    if (!event.dataTransfer.types.includes("Files")) return;
                    event.preventDefault();
                    setDragging(true);
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={(event) => {
                    if (!event.dataTransfer.files.length) return;
                    event.preventDefault();
                    setDragging(false);
                    onAttach([...event.dataTransfer.files]);
                }}
            >
                <header>
                    <button
                        type="button"
                        className={styles.title}
                        onClick={() => onWindow(small ? "open" : "small")}
                    >
                        {draft.subject || words.newMessage}
                    </button>
                    <IconButton
                        icon={small ? "up" : "minimise"}
                        label={small ? words.open : words.minimise}
                        onClick={() => onWindow(small ? "open" : "small")}
                    />
                    <IconButton
                        icon="maximise"
                        label={big ? words.restore : words.maximise}
                        onClick={() => onWindow(big ? "open" : "big")}
                    />
                    <IconButton
                        icon="close"
                        label={words.discard}
                        onClick={onDiscard}
                    />
                </header>
                {!small && (
                    <>
                        <Field
                            ref={to}
                            label={words.to}
                            value={draft.to}
                            list={people}
                            invalid={invalid}
                            placeholder={invalid ? words.invalid : undefined}
                            onChange={(value) => onChange({ to: value })}
                            end={
                                !draft.copies && (
                                    <TextButton
                                        label={words.copies}
                                        onClick={() =>
                                            onChange({ copies: true })
                                        }
                                    />
                                )
                            }
                        />
                        {draft.copies && (
                            <>
                                <Field
                                    label={words.cc}
                                    value={draft.cc}
                                    list={people}
                                    onChange={(value) =>
                                        onChange({ cc: value })
                                    }
                                />
                                <Field
                                    label={words.bcc}
                                    value={draft.bcc}
                                    list={people}
                                    onChange={(value) =>
                                        onChange({ bcc: value })
                                    }
                                />
                            </>
                        )}
                        <Field
                            label={words.subject}
                            value={draft.subject}
                            onChange={(value) => onChange({ subject: value })}
                        />
                        <textarea
                            ref={body}
                            className={styles.body}
                            value={draft.body}
                            aria-label={words.body}
                            placeholder={words.placeholder}
                            onChange={(event) =>
                                onChange({ body: event.target.value })
                            }
                        />
                        {draft.uploads.length > 0 && (
                            <ul className={styles.files}>
                                {draft.uploads.map((upload) => (
                                    <li key={upload.id}>
                                        <span>{upload.name}</span>
                                        <small>
                                            {messages.mail.files.size(
                                                upload.size,
                                            )}
                                        </small>
                                        <IconButton
                                            icon="close"
                                            label={words.remove(upload.name)}
                                            onClick={() => onDetach(upload.id)}
                                        />
                                    </li>
                                ))}
                            </ul>
                        )}
                        <footer>
                            <Button
                                label={words.send}
                                icon="send"
                                onClick={onSend}
                            />
                            <small>{words.hint}</small>
                            <span className={styles.space} />
                            <IconButton
                                icon="attachment"
                                label={words.attach}
                                onClick={() => picker.current?.click()}
                            />
                            <input
                                ref={picker}
                                type="file"
                                multiple
                                hidden
                                onChange={(event) => {
                                    onAttach([...(event.target.files ?? [])]);
                                    event.target.value = "";
                                }}
                            />
                        </footer>
                    </>
                )}
            </section>
        </>
    );
}
