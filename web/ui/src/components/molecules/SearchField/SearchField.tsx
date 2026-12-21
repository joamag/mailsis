import type { Ref } from "react";
import { Icon } from "../../atoms/Icon/Icon";
import { KeyHint } from "../../atoms/KeyHint/KeyHint";
import styles from "./SearchField.module.css";

type Props = {
    value: string;
    label: string;
    placeholder: string;
    onChange: (value: string) => void;
    /**
     * Clears the search and lets go of the cursor, on Esc.
     */
    onClear: () => void;
    ref?: Ref<HTMLInputElement>;
};

/**
 * The search field of the header, with its key.
 */
export function SearchField({
    value,
    label,
    placeholder,
    onChange,
    onClear,
    ref,
}: Props) {
    return (
        <label className={styles.field}>
            <Icon name="search" />
            <input
                ref={ref}
                type="search"
                value={value}
                placeholder={placeholder}
                aria-label={label}
                autoComplete="off"
                spellCheck={false}
                onChange={(event) => onChange(event.target.value)}
                onKeyDown={(event) => {
                    if (event.key !== "Escape") return;
                    event.stopPropagation();
                    event.currentTarget.blur();
                    onClear();
                }}
            />
            <KeyHint keys="/" />
        </label>
    );
}
