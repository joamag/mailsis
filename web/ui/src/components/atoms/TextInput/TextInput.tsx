import { useId } from "react";
import type { ReactNode, Ref } from "react";
import styles from "./TextInput.module.css";

type Props = {
    label: string;
    value: string;
    onChange: (value: string) => void;
    type?: "text" | "email" | "password";
    placeholder?: string;
    autoComplete?: string;
    /**
     * Marks the field as the one that is wrong, in red.
     */
    invalid?: boolean;
    /**
     * What sits inside the field, at its end, such as the Show of a password.
     */
    end?: ReactNode;
    onFocus?: () => void;
    onBlur?: () => void;
    ref?: Ref<HTMLInputElement>;
};

/**
 * Field with its label above it, for forms such as the sign-in.
 */
export function TextInput({
    label,
    value,
    onChange,
    type = "text",
    placeholder,
    autoComplete,
    invalid = false,
    end,
    onFocus,
    onBlur,
    ref,
}: Props) {
    const id = useId();
    const classNames = [styles.input];
    if (end) classNames.push(styles.room);

    return (
        <div className={styles.field}>
            <label className={styles.label} htmlFor={id}>
                {label}
            </label>
            <span className={styles.box}>
                <input
                    ref={ref}
                    id={id}
                    className={classNames.join(" ")}
                    type={type}
                    value={value}
                    placeholder={placeholder}
                    autoComplete={autoComplete}
                    spellCheck={false}
                    aria-invalid={invalid || undefined}
                    onChange={(event) => onChange(event.target.value)}
                    onFocus={onFocus}
                    onBlur={onBlur}
                />
                {end && <span className={styles.end}>{end}</span>}
            </span>
        </div>
    );
}
