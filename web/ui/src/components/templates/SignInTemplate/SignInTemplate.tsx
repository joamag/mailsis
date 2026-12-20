import type { ReactNode } from "react";
import styles from "./SignInTemplate.module.css";

type Props = {
    /**
     * What stands on the brown half: the balloon.
     */
    balloon: ReactNode;
    form: ReactNode;
};

/**
 * The sign-in screen: a brown half with the balloon, and the form beside
 * it. On phones, the balloon sits in a band above the form.
 */
export function SignInTemplate({ balloon, form }: Props) {
    return (
        <main className={styles.door}>
            <div className={styles.sea}>{balloon}</div>
            <div className={styles.side}>{form}</div>
        </main>
    );
}
