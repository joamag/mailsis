import { useEffect, useRef } from "react";
import { calm } from "../../../state/motion";
import { Balloon } from "../../atoms/Balloon/Balloon";
import styles from "./Courier.module.css";

/**
 * How long the balloon takes to carry a sent email away, in milliseconds.
 */
export const FLIGHT_TIME = 1500;

/**
 * Where the balloon picks the letter up, from the left of the window.
 */
export const pickupOf = (left: number, width: number, room: number) =>
    Math.max(70, Math.min(left + width / 2, room - 150));

type Props = {
    /**
     * Where the email was sent from: the left and the width of its window.
     */
    from: { left: number; width: number };
    onDone: () => void;
};

/**
 * The balloon that carries a sent email away. It comes down for the
 * letter just as the window folds into it, picks it up in its basket, and
 * floats off, while the user is already back at work. With less motion it
 * doesn't come at all.
 */
export function Courier({ from, onDone }: Props) {
    const courier = useRef<HTMLDivElement>(null);
    const done = useRef(onDone);

    useEffect(() => {
        done.current = onDone;
    });

    useEffect(() => {
        const element = courier.current;
        if (!element) return;
        if (calm() || typeof element.animate !== "function") {
            done.current();
            return;
        }
        const room = window.innerWidth;
        const height = window.innerHeight;
        const x = pickupOf(from.left, from.width, room);
        element.style.left = `${x - 48}px`;
        const flight = element.animate(
            [
                {
                    transform: `translate(${-x * 0.4}px, ${-height * 0.7}px) rotate(6deg)`,
                    easing: "cubic-bezier(0.3, 0.2, 0.5, 1)",
                },
                {
                    transform: "translate(0, -6px)",
                    offset: 0.34,
                    easing: "ease-in-out",
                },
                {
                    transform: "translate(10px, -2px) rotate(-2deg)",
                    offset: 0.44,
                    easing: "cubic-bezier(0.5, 0, 0.75, 0.5)",
                },
                {
                    transform: `translate(${room - x + 120}px, ${-height * 0.75}px) rotate(-6deg)`,
                },
            ],
            { duration: FLIGHT_TIME, fill: "forwards" },
        );
        flight.onfinish = () => done.current();
        return () => flight.cancel();
    }, [from.left, from.width]);

    return (
        <div ref={courier} className={styles.courier} aria-hidden="true">
            <Balloon roaring carrying />
        </div>
    );
}
