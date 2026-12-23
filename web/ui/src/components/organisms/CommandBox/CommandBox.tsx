import { useId, useState } from "react";
import type { KeyboardEvent } from "react";
import type { Conversation } from "../../../api/types";
import type { Command, CommandId } from "../../../state/commands";
import { messages } from "../../../strings/messages";
import { Avatar } from "../../atoms/Avatar/Avatar";
import { Icon } from "../../atoms/Icon/Icon";
import { KeyHint } from "../../atoms/KeyHint/KeyHint";
import styles from "./CommandBox.module.css";

type Props = {
    query: string;
    /**
     * The commands that have what is typed.
     */
    commands: Command[];
    /**
     * The emails found with what is typed.
     */
    emails: Conversation[];
    onQuery: (query: string) => void;
    onCommand: (id: CommandId) => void;
    onEmail: (thread: string) => void;
    onSearch: (query: string) => void;
    onClose: () => void;
};

/**
 * The command box, over the app dimmed. It finds commands with their keys,
 * folders and emails, and its last option shows every email with what is
 * typed. The arrows choose, `Enter` does it, and `Esc` closes it.
 */
export function CommandBox({
    query,
    commands,
    emails,
    onQuery,
    onCommand,
    onEmail,
    onSearch,
    onClose,
}: Props) {
    const [chosen, setChosen] = useState(0);
    const list = useId();
    const words = messages.commands;
    const options = [
        ...commands.map((command) => () => onCommand(command.id)),
        ...emails.map((email) => () => onEmail(email.thread)),
        ...(emails.length ? [() => onSearch(query.trim())] : []),
    ];
    const at = Math.min(chosen, Math.max(0, options.length - 1));
    const option = (index: number) => `${list}-${index}`;

    const press = (event: KeyboardEvent<HTMLInputElement>) => {
        if (event.key === "Escape") {
            event.preventDefault();
            event.stopPropagation();
            onClose();
        } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
            event.preventDefault();
            const step = event.key === "ArrowDown" ? 1 : -1;
            setChosen(Math.max(0, Math.min(options.length - 1, at + step)));
        } else if (event.key === "Enter" && options.length) {
            event.preventDefault();
            options[at]();
        }
    };

    /**
     * The props of an option of the list, at its place in it.
     */
    const optionOf = (index: number) => ({
        id: option(index),
        type: "button" as const,
        role: "option",
        "aria-selected": index === at,
        onClick: options[index],
        onPointerMove: () => setChosen(index),
    });

    return (
        <>
            <div className={styles.veil} aria-hidden="true" onClick={onClose} />
            <section
                className={styles.box}
                role="dialog"
                aria-modal="true"
                aria-label={words.label}
            >
                <input
                    className={styles.field}
                    role="combobox"
                    aria-label={words.label}
                    aria-expanded="true"
                    aria-controls={list}
                    aria-activedescendant={
                        options.length ? option(at) : undefined
                    }
                    placeholder={words.placeholder}
                    value={query}
                    autoFocus
                    autoComplete="off"
                    spellCheck={false}
                    onChange={(event) => {
                        setChosen(0);
                        onQuery(event.target.value);
                    }}
                    onKeyDown={press}
                />
                <div
                    id={list}
                    className={styles.options}
                    role="listbox"
                    aria-label={words.results}
                >
                    {commands.map((command, index) => (
                        <button key={command.id} {...optionOf(index)}>
                            <span className={styles.label}>
                                {command.label}
                            </span>
                            {command.key && <KeyHint keys={command.key} />}
                        </button>
                    ))}
                    {emails.map((email, index) => (
                        <button
                            key={email.thread}
                            {...optionOf(commands.length + index)}
                        >
                            <Avatar
                                name={email.latest.from.name}
                                address={email.latest.from.address}
                                size="small"
                            />
                            <span className={styles.label}>
                                {email.latest.subject ||
                                    messages.mail.noSubject}
                            </span>
                        </button>
                    ))}
                    {emails.length > 0 && (
                        <button {...optionOf(options.length - 1)}>
                            <Icon name="search" />
                            <span className={styles.label}>
                                {words.everything(query.trim())}
                            </span>
                        </button>
                    )}
                    {!options.length && <p>{words.nothing}</p>}
                </div>
            </section>
        </>
    );
}
