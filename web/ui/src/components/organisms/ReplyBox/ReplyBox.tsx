import { useEffect, useId, useLayoutEffect, useRef } from "react";
import type { Ref } from "react";
import type { Draft, Mode } from "../../../state/draft";
import { messages } from "../../../strings/messages";
import { Avatar } from "../../atoms/Avatar/Avatar";
import { Button } from "../../atoms/Button/Button";
import { Icon } from "../../atoms/Icon/Icon";
import { IconButton } from "../../atoms/IconButton/IconButton";
import { KeyHint } from "../../atoms/KeyHint/KeyHint";
import { TextButton } from "../../atoms/TextButton/TextButton";
import { Notice } from "../../molecules/Notice/Notice";
import styles from "./ReplyBox.module.css";

/**
 * The tallest the editor grows, in pixels, before it scrolls.
 */
const TALLEST = 440;

type Props = {
    me: { name: string; address: string };
    /**
     * Everyone the reply goes to, by name, or with their address when it
     * isn't the sender's.
     */
    to: string[];
    /**
     * The address of the sender of the email answered, when the reply goes
     * to another one, which the box warns of.
     */
    sender?: string;
    /**
     * The names of the others it went to, whom Reply all adds in Cc.
     */
    others: string[];
    /**
     * The draft written in place for this conversation, if there is one.
     */
    draft?: Draft;
    invalid: boolean;
    people?: string;
    onReply: (mode: Mode) => void;
    onChange: (change: Partial<Draft>) => void;
    onSend: () => void;
    onPop: () => void;
    onDiscard: () => void;
    ref?: Ref<HTMLElement>;
};

const MODES: Mode[] = ["reply", "all", "forward"];
const ICONS = { reply: "reply", all: "replyAll", forward: "forward" } as const;

/**
 * The box under the last message of a conversation, to answer it in place.
 *
 * Folded, it is a row like the messages above it, with a field that says
 * who the reply goes to, and Reply all and Forward beside it. Open, the
 * field grows into an editor, with a switch between the three ways to
 * answer, which keep what was written. It names everyone a reply goes to,
 * and warns when that isn't the sender, as someone passing for them may ask.
 */
export function ReplyBox({
    me,
    to,
    sender,
    others,
    draft,
    invalid,
    people,
    onReply,
    onChange,
    onSend,
    onPop,
    onDiscard,
    ref,
}: Props) {
    const body = useRef<HTMLTextAreaElement>(null);
    const address = useRef<HTMLInputElement>(null);
    const whom = useId();
    const warning = useId();
    const open = draft && !draft.folded;
    const words = messages.reply;

    // Grow the editor with its text, and give it the cursor as it opens
    useLayoutEffect(() => {
        const element = body.current;
        if (!element) return;
        element.style.height = "auto";
        element.style.height = `${Math.min(element.scrollHeight + 2, TALLEST)}px`;
    });

    useEffect(() => {
        if (!open) return;
        const field =
            draft?.mode === "forward" && !draft.to
                ? address.current
                : body.current;
        field?.focus({ preventScroll: true });
        if (field === body.current && body.current) {
            const end = body.current.value.length;
            body.current.setSelectionRange(end, end);
        }
        // Run only when the box opens or its mode changes
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [open, draft?.mode]);

    if (!open) {
        const mode = draft?.mode ?? "reply";
        return (
            <div className={styles.box}>
                <Avatar name={me.name} address={me.address} own />
                <div className={styles.folded}>
                    <button
                        type="button"
                        className={styles.field}
                        onClick={() => onReply(mode)}
                    >
                        <Icon name={ICONS[mode]} />
                        <span>
                            {draft ? words.yours(mode, to) : words.replyTo(to)}
                        </span>
                        <KeyHint keys="R" />
                    </button>
                    {others.length > 0 && (
                        <TextButton
                            label={words.modes.all}
                            icon="replyAll"
                            onClick={() => onReply("all")}
                        />
                    )}
                    <TextButton
                        label={words.modes.forward}
                        icon="forward"
                        onClick={() => onReply("forward")}
                    />
                </div>
            </div>
        );
    }

    const mode = draft.mode ?? "reply";
    return (
        <section
            ref={ref}
            className={`${styles.box} ${styles.writing}`}
            data-reply
            aria-label={words.modes[mode]}
            onKeyDown={(event) => {
                if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
                    event.preventDefault();
                    onSend();
                }
            }}
        >
            <Avatar name={me.name} address={me.address} own />
            <div className={styles.editor}>
                <header>
                    <div
                        className={styles.modes}
                        role="group"
                        aria-label={words.modesLabel}
                    >
                        {MODES.filter(
                            (each) => each !== "all" || others.length > 0,
                        ).map((each) => (
                            <button
                                key={each}
                                type="button"
                                aria-pressed={each === mode}
                                onClick={() => onReply(each)}
                            >
                                <Icon name={ICONS[each]} />
                                {words.modes[each]}
                            </button>
                        ))}
                    </div>
                    {mode === "forward" ? (
                        <label
                            className={`${styles.to} ${invalid ? styles.invalid : ""}`}
                        >
                            <span>{messages.compose.to}</span>
                            <input
                                ref={address}
                                value={draft.to}
                                list={people}
                                placeholder={
                                    invalid
                                        ? messages.compose.invalid
                                        : words.forwardTo
                                }
                                aria-invalid={invalid || undefined}
                                autoComplete="off"
                                onChange={(event) =>
                                    onChange({ to: event.target.value })
                                }
                            />
                        </label>
                    ) : (
                        <p id={whom} className={styles.who}>
                            {words.toLine(to, mode === "all" ? others : [])}
                        </p>
                    )}
                </header>
                {mode !== "forward" && sender && (
                    <div className={styles.warning}>
                        <Notice
                            id={warning}
                            tone="wait"
                            text={words.diverted(sender)}
                        />
                    </div>
                )}
                <textarea
                    ref={body}
                    className={styles.body}
                    value={draft.body}
                    aria-label={words.modes[mode]}
                    aria-describedby={
                        mode === "forward" ? undefined : `${whom} ${warning}`
                    }
                    placeholder={
                        mode === "forward"
                            ? words.forwardPlaceholder
                            : words.placeholder
                    }
                    onChange={(event) => onChange({ body: event.target.value })}
                />
                {mode === "forward" && draft.quote && (
                    <div className={styles.quote} aria-label={words.quote}>
                        <p>{draft.quote}</p>
                    </div>
                )}
                <footer>
                    <Button
                        label={messages.compose.send}
                        icon="send"
                        onClick={onSend}
                    />
                    <small>{messages.compose.hint}</small>
                    <span className={styles.space} />
                    <IconButton
                        icon="external"
                        label={words.pop}
                        onClick={onPop}
                    />
                    <IconButton
                        icon="trash"
                        label={messages.compose.discard}
                        onClick={onDiscard}
                    />
                </footer>
            </div>
        </section>
    );
}
