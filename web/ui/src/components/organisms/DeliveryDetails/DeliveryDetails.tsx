import type { MessageView } from "../../../api/types";
import { messages } from "../../../strings/messages";
import { Seal } from "../../atoms/Seal/Seal";
import { TextButton } from "../../atoms/TextButton/TextButton";
import styles from "./DeliveryDetails.module.css";

type Props = {
    message: MessageView;
    onRaw: () => void;
};

const CHECKS = ["spf", "dkim", "dmarc"] as const;

/**
 * How Mailsis handled an email, in four steps: how it was received, the
 * checks of its sender, the rule that routed it and where it was stored.
 * Technical details never move.
 */
export function DeliveryDetails({ message, onRaw }: Props) {
    const words = messages.mail.details;
    const { received, checks, route } = message;

    return (
        <aside className={styles.details} aria-label={words.label}>
            <h3>{words.title}</h3>
            <ol>
                <li>
                    <b>{words.received}</b>
                    <span>
                        {received
                            ? words.receivedText(
                                  received.protocol,
                                  received.port,
                                  received.encrypted,
                              )
                            : words.unknown}
                    </span>
                </li>
                <li>
                    <b>{words.checked}</b>
                    {checks ? (
                        <span className={styles.seals}>
                            {CHECKS.map((check) => (
                                <Seal
                                    key={check}
                                    name={check.toUpperCase()}
                                    passed={checks[check] === "pass"}
                                    result={
                                        checks[check] === "pass"
                                            ? words.passed
                                            : checks[check] === "fail"
                                              ? words.failed
                                              : checks[check]
                                    }
                                />
                            ))}
                        </span>
                    ) : (
                        <span>{words.notChecked}</span>
                    )}
                </li>
                <li>
                    <b>{words.routed}</b>
                    {route ? (
                        <code>{route.rule}</code>
                    ) : (
                        <span>{words.unknown}</span>
                    )}
                </li>
                <li>
                    <b>{words.stored}</b>
                    {route ? (
                        <code>{route.handler}</code>
                    ) : (
                        <span>{words.unknown}</span>
                    )}
                </li>
            </ol>
            <span className={styles.raw}>
                <TextButton label={words.raw} onClick={onRaw} />
            </span>
        </aside>
    );
}
