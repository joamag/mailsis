import styles from "./Avatar.module.css";

/**
 * Colours avatars are drawn in, dark enough for white initials.
 */
const COLOURS = [
    "#2F6B66",
    "#B4534A",
    "#5B4A44",
    "#7A5A1E",
    "#C9410F",
    "#3C5A8A",
    "#8A3C6B",
    "#A8621B",
    "#4E6B2F",
    "#2F5D7C",
    "#3F6C8F",
    "#5E5A2C",
];

/**
 * The colour of the user's own avatar.
 */
const OWN = "#7A4430";

/**
 * Picks the colour of an address, the same every time it shows.
 */
export const colourOf = (address: string) => {
    let hash = 0;
    for (const char of address.toLowerCase()) {
        hash = (hash * 31 + char.charCodeAt(0)) | 0;
    }
    return COLOURS[Math.abs(hash) % COLOURS.length];
};

/**
 * The initials of a name, or of the address when there is no name.
 */
export const initialsOf = (name: string, address: string) => {
    const words = (name || address.split("@")[0] || "?")
        .split(/[\s._-]+/)
        .filter(Boolean);
    return words
        .slice(0, 2)
        .map((word) => [...word][0])
        .join("")
        .toUpperCase();
};

type Props = {
    name: string;
    address: string;
    /**
     * Draws the user's own avatar, in a colour of its own.
     */
    own?: boolean;
    size?: "small" | "regular" | "large";
};

/**
 * A round mark with the initials of a person, in a colour that is theirs.
 */
export function Avatar({
    name,
    address,
    own = false,
    size = "regular",
}: Props) {
    return (
        <span
            className={`${styles.avatar} ${styles[size]}`}
            style={{ background: own ? OWN : colourOf(address) }}
            aria-hidden="true"
        >
            {initialsOf(name, address)}
        </span>
    );
}
