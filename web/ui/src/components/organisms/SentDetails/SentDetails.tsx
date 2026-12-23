import type { MessageView } from "../../../api/types";
import { summaryOf } from "../../../state/delivery";
import { messages } from "../../../strings/messages";
import { TextButton } from "../../atoms/TextButton/TextButton";
import styles from "../DeliveryDetails/DeliveryDetails.module.css";

type Props = {
    message: MessageView;
    /**
     * The address of the user, who sent it.
     */
    me: string;
    now: number;
    onRaw: () => void;
};

/**
 * How an email the user sent was handled: accepted from them, signed with
 * DKIM, and where it stands with its recipients. Technical details never move.
 */
export function SentDetails({ message, me, now, onRaw }: Props) {
    const words = messages.delivery;
    const state = summaryOf(message.deliveries);
    const told = message.deliveries.filter(
        (delivery) => delivery.state === state,
    );

    return (
        <aside
            className={styles.details}
            aria-label={messages.mail.details.label}
        >
            <h3>{words.title}</h3>
            <ol>
                <li>
                    <b>{words.accepted}</b>
                    <span>{words.acceptedText(me)}</span>
                </li>
                <li>
                    <b>{words.signed}</b>
                    <span>
                        {message.signed
                            ? words.signedText(message.signed)
                            : words.notSigned}
                    </span>
                </li>
                <li>
                    <b>{words.states[state]}</b>
                    {told.map((delivery) => (
                        <span key={delivery.recipient} className={styles.line}>
                            {state === "delivered"
                                ? delivery.host === "Mailsis"
                                    ? words.local
                                    : words.deliveredTo(
                                          delivery.host,
                                          delivery.encrypted,
                                      )
                                : state === "sending"
                                  ? words.waiting
                                  : state === "retrying"
                                    ? `${delivery.reason}. ${words.nextTry(delivery.next_try, delivery.give_up, now)}`
                                    : delivery.reason}
                        </span>
                    ))}
                </li>
            </ol>
            <span className={styles.raw}>
                <TextButton label={messages.mail.details.raw} onClick={onRaw} />
            </span>
        </aside>
    );
}
