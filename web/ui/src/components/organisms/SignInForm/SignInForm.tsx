import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { messages } from "../../../strings/messages";
import { Button } from "../../atoms/Button/Button";
import { Logo } from "../../atoms/Logo/Logo";
import { TextButton } from "../../atoms/TextButton/TextButton";
import { TextInput } from "../../atoms/TextInput/TextInput";
import styles from "./SignInForm.module.css";

/**
 * Why a sign-in failed: an address that isn't one, no password, a password
 * that doesn't match, too many tries, or a server that can't be reached.
 */
export type SignInError =
    "address" | "password" | "wrong" | "throttled" | "offline";

/**
 * Whether the password has the cursor, and whether it is shown.
 */
export type Secret = "hidden" | "shown" | undefined;

type Props = {
    onSubmit: (address: string, password: string) => void;
    /**
     * Why the last try failed, if it did.
     */
    error?: SignInError;
    /**
     * Counts the tries that failed, so that each one is told anew.
     */
    attempt?: number;
    /**
     * Holds the form back while the server answers.
     */
    busy?: boolean;
    /**
     * Tells where the end of the address is, as it is typed, in the window.
     */
    onLook?: (point: { x: number; y: number }) => void;
    /**
     * Tells whether the password has the cursor, and whether it is shown.
     */
    onSecret?: (secret: Secret) => void;
};

/**
 * The point at the end of what is typed in a field, in the window.
 */
const endOf = (input: HTMLInputElement) => {
    const rect = input.getBoundingClientRect();
    return {
        x: rect.left + 16 + Math.min(rect.width - 40, input.value.length * 8.4),
        y: rect.top + rect.height / 2,
    };
};

/**
 * The sign-in form, with the same address and password as in a mail app.
 *
 * It can be used from the first moment: the address has the cursor at once,
 * and errors show in a space that is always kept, so that nothing jumps.
 */
export function SignInForm({
    onSubmit,
    error,
    attempt = 0,
    busy = false,
    onLook,
    onSecret,
}: Props) {
    const [address, setAddress] = useState("");
    const [password, setPassword] = useState("");
    const [shown, setShown] = useState(false);
    const [told, setTold] = useState(attempt);
    const addressRef = useRef<HTMLInputElement>(null);
    const passwordRef = useRef<HTMLInputElement>(null);
    const formRef = useRef<HTMLFormElement>(null);

    // A wrong password is cleared, and the address is kept
    if (told !== attempt) {
        setTold(attempt);
        if (error === "wrong") setPassword("");
    }

    useEffect(() => {
        addressRef.current?.focus();
    }, []);

    useEffect(() => {
        if (!attempt || !error) return;
        const field =
            error === "address" ? addressRef.current : passwordRef.current;
        field?.focus();
        const form = formRef.current;
        if (!form) return;
        form.classList.remove(styles.shake);
        void form.offsetWidth;
        form.classList.add(styles.shake);
    }, [attempt, error]);

    const submit = (event: FormEvent) => {
        event.preventDefault();
        if (!busy) onSubmit(address.trim(), password);
    };

    const toggle = () => {
        const next = !shown;
        setShown(next);
        passwordRef.current?.focus();
        onSecret?.(next ? "shown" : "hidden");
    };

    return (
        <form
            ref={formRef}
            className={styles.form}
            noValidate
            onSubmit={submit}
        >
            <span className={styles.logo}>
                <Logo size={36} />
            </span>
            <h1 className={styles.title}>{messages.signIn.title}</h1>
            <p className={styles.intro}>{messages.signIn.intro}</p>
            <TextInput
                ref={addressRef}
                label={messages.signIn.address}
                type="email"
                value={address}
                placeholder={messages.signIn.addressHint}
                autoComplete="username"
                invalid={error === "address"}
                onChange={(value) => {
                    setAddress(value);
                    if (addressRef.current) onLook?.(endOf(addressRef.current));
                }}
                onFocus={() => {
                    if (addressRef.current) onLook?.(endOf(addressRef.current));
                }}
            />
            <TextInput
                ref={passwordRef}
                label={messages.signIn.password}
                type={shown ? "text" : "password"}
                value={password}
                autoComplete="current-password"
                invalid={error === "password" || error === "wrong"}
                onChange={setPassword}
                onFocus={() => onSecret?.(shown ? "shown" : "hidden")}
                onBlur={() => onSecret?.(undefined)}
                end={
                    <span
                        className={styles.peek}
                        onMouseDown={(event) => event.preventDefault()}
                    >
                        <TextButton
                            label={
                                shown
                                    ? messages.signIn.hide
                                    : messages.signIn.show
                            }
                            description={
                                shown
                                    ? messages.signIn.hideLabel
                                    : messages.signIn.showLabel
                            }
                            pressed={shown}
                            onClick={toggle}
                        />
                    </span>
                }
            />
            <p className={styles.error} role="alert">
                {error && messages.signIn.errors[error]}
            </p>
            <Button label={messages.signIn.submit} submit disabled={busy} />
        </form>
    );
}
