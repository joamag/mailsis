import {
    useCallback,
    useEffect,
    useImperativeHandle,
    useRef,
    useState,
} from "react";
import type { Ref } from "react";
import { Balloon } from "../../atoms/Balloon/Balloon";
import type { Mood } from "../../atoms/Balloon/Balloon";
import styles from "./SignInBalloon.module.css";

/**
 * The way to tell the balloon where to look.
 */
export type SignInBalloonHandle = {
    /**
     * Turns its eyes to a point of the window.
     */
    lookAt: (point: { x: number; y: number }) => void;
};

type Props = {
    mood?: Exclude<Mood, "asleep">;
    ref?: Ref<SignInBalloonHandle>;
};

/**
 * How far the pupils move, at most, in units of the drawing.
 */
const REACH = 8;

/**
 * The balloon of the sign-in screen, on the brown half.
 *
 * It floats up from below with its burner roaring, settles and bobs, and its
 * eyes follow the pointer. It only decorates: nothing waits for it.
 */
export function SignInBalloon({ mood = "rest", ref }: Props) {
    const [arriving, setArriving] = useState(true);
    const [gaze, setGaze] = useState({ x: 0, y: 0 });
    const drawing = useRef<HTMLDivElement>(null);

    const lookAt = useCallback((point: { x: number; y: number }) => {
        const rect = drawing.current?.getBoundingClientRect();
        if (!rect || !rect.width) return;
        const dx = point.x - (rect.left + rect.width * 0.5);
        const dy = point.y - (rect.top + rect.height * 0.36);
        const distance = Math.hypot(dx, dy) || 1;
        const reach = Math.min(1, distance / 120) * REACH;
        setGaze({
            x: Number(((dx / distance) * reach).toFixed(1)),
            y: Number(((dy / distance) * reach).toFixed(1)),
        });
    }, []);

    useImperativeHandle(ref, () => ({ lookAt }), [lookAt]);

    // Follow the mouse with its eyes, wherever it is on the screen
    useEffect(() => {
        const follow = (event: PointerEvent) => {
            if (event.pointerType === "mouse") {
                lookAt({ x: event.clientX, y: event.clientY });
            }
        };
        window.addEventListener("pointermove", follow);
        return () => window.removeEventListener("pointermove", follow);
    }, [lookAt]);

    const classNames = [styles.sky];
    if (arriving) classNames.push(styles.arriving);
    if (mood === "shy" || mood === "peek") classNames.push(styles.still);

    return (
        <div className={classNames.join(" ")}>
            <div
                className={styles.flight}
                onAnimationEnd={(event) => {
                    if (event.target === event.currentTarget)
                        setArriving(false);
                }}
            >
                <div ref={drawing} className={styles.balloon}>
                    <Balloon mood={mood} gaze={gaze} roaring={arriving} />
                </div>
            </div>
        </div>
    );
}
