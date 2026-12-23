import type { ReactNode, Ref } from "react";
import styles from "./Field.module.css";

type Props = {
    label: string;
    value: string;
    onChange: (value: string) => void;
    placeholder?: string;
    /**
     * Shakes the field and marks it in red, when what it holds was refused.
     */
    invalid?: boolean;
    /**
     * The list of suggestions the browser offers, by its id.
     */
    list?: string;
    /**
     * What sits at the end of the row, such as the way to Cc and Bcc.
     */
    end?: ReactNode;
    ref?: Ref<HTMLInputElement>;
};

/**
 * A row of the compose window: its label and a field without a box.
 */
export function Field({
    label,
    value,
    onChange,
    placeholder,
    invalid = false,
    list,
    end,
    ref,
}: Props) {
    const classNames = [styles.field];
    if (invalid) classNames.push(styles.invalid);

    return (
        <div className={classNames.join(" ")}>
            <label>
                <span>{label}</span>
                <input
                    ref={ref}
                    value={value}
                    placeholder={placeholder}
                    list={list}
                    autoComplete="off"
                    spellCheck={false}
                    aria-invalid={invalid || undefined}
                    onChange={(event) => onChange(event.target.value)}
                />
            </label>
            {end}
        </div>
    );
}
