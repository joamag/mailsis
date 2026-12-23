import { useId } from "react";
import styles from "./Balloon.module.css";

/**
 * What the balloon is doing.
 *
 * At rest it blinks now and then and its flame flickers. Shy, a cloud drifts
 * over its eyes, and peeking, the cloud moves aside a little. Sad, its mouth
 * opens, its burner goes out and it sags. Glad, it squashes, bounces and
 * grins. Asleep, its eyes shut and its burner turns down.
 */
export type Mood = "rest" | "shy" | "peek" | "sad" | "glad" | "asleep";

type Props = {
    mood?: Mood;
    /**
     * Where its eyes look, as how far its pupils move, up to 8 either way.
     */
    gaze?: { x: number; y: number };
    /**
     * Roars its burner, as it does when it floats up.
     */
    roaring?: boolean;
    /**
     * Draws it as the mark of the logo: no letter, no flame and no details.
     */
    mark?: boolean;
    /**
     * Takes a letter in its basket: the basket dips, and the letter pops in.
     */
    carrying?: boolean;
};

const ENVELOPE =
    "M86 42C152 30 288 30 354 42C380 48 394 68 392 96C398 160 398 222 390 264C386 288 366 302 342 304C288 308 152 308 98 304C74 302 54 288 50 264C42 222 42 160 48 96C46 68 60 48 86 42Z";
const PAPER = "#FFF6EF";
const INK = "#2C1510";

/**
 * An eye of the balloon, with a lid that comes down to shut it.
 */
function Eye({ x, gaze }: { x: number; gaze?: { x: number; y: number } }) {
    return (
        <g>
            <circle cx={x} cy="190" r="25.65" fill={PAPER} />
            <g
                className={styles.look}
                style={
                    gaze && {
                        transform: `translate(${gaze.x}px, ${gaze.y}px)`,
                    }
                }
            >
                <g className={styles.blink}>
                    <circle cx={x + 2.85} cy="192.14" r="14.25" fill={INK} />
                    <circle
                        className={styles.fine}
                        cx={x + 8.84}
                        cy="185.16"
                        r="4.85"
                        fill={PAPER}
                    />
                </g>
            </g>
            <g
                className={styles.lid}
                style={{ transformOrigin: `${x}px 163.35px` }}
            >
                <circle cx={x} cy="190" r="27.15" fill="var(--balloon)" />
            </g>
            <path
                className={styles.shut}
                d={`M${x - 18.47} 192Q${x} 205.39 ${x + 18.47} 192`}
                fill="none"
                stroke={INK}
                strokeWidth="6.2"
                strokeLinecap="round"
            />
        </g>
    );
}

/**
 * The mascot of Mailsis: a hot-air balloon shaped like an envelope, with a
 * face, which carries a letter in its basket. It only decorates.
 */
export function Balloon({
    mood = "rest",
    gaze,
    roaring = false,
    mark = false,
    carrying = false,
}: Props) {
    const clip = `balloon${useId().replace(/[^a-zA-Z0-9]/g, "")}`;
    const classNames = [styles.balloon, styles[mood]];
    if (roaring) classNames.push(styles.roaring);
    if (mark) classNames.push(styles.mark);
    if (carrying) classNames.push(styles.carrying);

    return (
        <svg
            className={classNames.join(" ")}
            viewBox="0 0 440 460"
            aria-hidden="true"
        >
            <g
                className={styles.sleep}
                fill="none"
                stroke="var(--balloon-detail)"
                strokeWidth="8"
                strokeLinecap="round"
                strokeLinejoin="round"
            >
                <path d="M352 40h20l-20 22h20" />
                <path d="M384 8h26l-26 28h26" />
                <path d="M420 -22h18l-18 20h18" />
            </g>
            <g className={styles.envelope}>
                <path d={ENVELOPE} fill="var(--balloon)" />
                <path
                    d="M184 302H256L246 326H194Z"
                    fill="var(--balloon-detail)"
                />
                <clipPath id={clip}>
                    <path d={ENVELOPE} />
                </clipPath>
                <g clipPath={`url(#${clip})`}>
                    <path
                        d="M62 56L220 146L378 56"
                        fill="none"
                        stroke="var(--balloon-mark)"
                        strokeWidth="13"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                    />
                    <g transform="rotate(6 344 252)">
                        <path
                            d="M322 226h44v52h-44z"
                            fill="var(--balloon-mark)"
                        />
                        <path
                            className={styles.fine}
                            d="M330 236h28v32h-28z"
                            fill="none"
                            stroke={PAPER}
                            strokeWidth="4"
                        />
                    </g>
                    <Eye x={180.1} gaze={gaze} />
                    <Eye x={259.9} gaze={gaze} />
                    <ellipse
                        className={styles.fine}
                        cx="149.7"
                        cy="226.1"
                        rx="16.15"
                        ry="9.5"
                        fill={PAPER}
                        opacity=".32"
                    />
                    <ellipse
                        className={styles.fine}
                        cx="290.3"
                        cy="226.1"
                        rx="16.15"
                        ry="9.5"
                        fill={PAPER}
                        opacity=".32"
                    />
                    <path
                        className={styles.smile}
                        d="M199.1 228Q220 247 240.9 228"
                        fill="none"
                        stroke={INK}
                        strokeWidth="7.6"
                        strokeLinecap="round"
                    />
                    <ellipse
                        className={styles.gasp}
                        cx="220"
                        cy="237.5"
                        rx="9.5"
                        ry="12.35"
                        fill={INK}
                    />
                    <path
                        className={styles.grin}
                        d="M193.4 226.1Q220 228 246.6 226.1Q244.7 258.4 220 258.4Q195.3 258.4 193.4 226.1Z"
                        fill={INK}
                    />
                </g>
                <g className={styles.cloud}>
                    <path
                        d="M114 216C98 188 128 164 156 180C168 150 214 148 228 176C248 160 284 170 286 196C318 194 334 224 312 240H130C104 240 96 224 114 216Z"
                        fill={PAPER}
                        stroke="var(--balloon-gap)"
                        strokeWidth="9"
                        style={{ paintOrder: "stroke" }}
                    />
                    <path
                        d="M150 220Q170 208 190 218"
                        fill="none"
                        stroke="#F3C6AE"
                        strokeWidth="6"
                        strokeLinecap="round"
                    />
                </g>
            </g>
            <path
                d="M190 326L186 370M250 326L254 370"
                fill="none"
                stroke="var(--balloon-detail)"
                strokeWidth="5"
                strokeLinecap="round"
            />
            <g className={styles.flame}>
                <path
                    d="M220 326C236 342 240 356 231 367C226 373 214 373 209 367C200 356 204 342 220 326Z"
                    fill="#FFB45C"
                />
                <path
                    d="M220 344C227 352 227 361 222 366C220 368 218 368 216 366C213 361 213 352 220 344Z"
                    fill="#FFF1C4"
                />
            </g>
            <g className={styles.letter} transform="rotate(14 266 352)">
                <rect
                    x="240"
                    y="332"
                    width="54"
                    height="35.64"
                    rx="3.78"
                    fill={PAPER}
                    stroke={INK}
                    strokeWidth="7"
                />
                <path
                    d="M244 337L267 354.1L290 337"
                    fill="#FFDCC6"
                    stroke={INK}
                    strokeWidth="7"
                    strokeLinejoin="round"
                />
            </g>
            <g className={styles.basket}>
                <path
                    d="M182 372H258L251 428Q250 436 242 436H198Q190 436 189 428Z"
                    fill="var(--balloon-detail)"
                />
                <path
                    className={styles.fine}
                    d="M200 384V430M220 384V432M240 384V430"
                    stroke="var(--balloon-gap)"
                    strokeWidth="4"
                    opacity=".35"
                />
                <path
                    d="M176 364H264Q270 364 270 370V376Q270 382 264 382H176Q170 382 170 376V370Q170 364 176 364Z"
                    fill={INK}
                />
            </g>
        </svg>
    );
}
