import { useLayoutEffect, useRef } from "react";
import { Icon } from "../../atoms/Icon/Icon";
import styles from "./ViewSwitch.module.css";

type View = "list" | "split" | "focus";

type Props = {
    view: View;
    /**
     * The name of each view, and the key that chooses it.
     */
    labels: Record<View, string>;
    keys: Record<View, string>;
    groupLabel: string;
    /**
     * Leaves Split out, as phones do.
     */
    narrow?: boolean;
    onChange: (view: View) => void;
};

const VIEWS: View[] = ["list", "split", "focus"];

/**
 * The switch between List, Split and Focus: a track with a thumb that
 * springs to the view that is chosen.
 */
export function ViewSwitch({
    view,
    labels,
    keys,
    groupLabel,
    narrow = false,
    onChange,
}: Props) {
    const thumb = useRef<HTMLElement>(null);
    const track = useRef<HTMLDivElement>(null);

    // The thumb moves by a transform to the chosen view, whatever its width
    useLayoutEffect(() => {
        const button = track.current?.querySelector<HTMLElement>(
            "[aria-pressed=true]",
        );
        if (!thumb.current || !button) return;
        thumb.current.style.width = `${button.offsetWidth}px`;
        thumb.current.style.transform = `translateX(${button.offsetLeft - 3}px)`;
    });

    return (
        <div
            ref={track}
            className={styles.track}
            role="group"
            aria-label={groupLabel}
        >
            <i ref={thumb} className={styles.thumb} aria-hidden="true" />
            {VIEWS.filter((each) => !narrow || each !== "split").map((each) => (
                <button
                    key={each}
                    type="button"
                    className={styles.choice}
                    style={{ viewTransitionName: `sw-${each}` }}
                    aria-pressed={each === view}
                    title={`${labels[each]}, key ${keys[each]}`}
                    onClick={() => onChange(each)}
                >
                    <Icon name={each} />
                    <em>{labels[each]}</em>
                </button>
            ))}
        </div>
    );
}
