import { useEffect, useRef, useState } from "react";
import { ApiError } from "../../api/client";
import type { Mood } from "../../components/atoms/Balloon/Balloon";
import { SignInBalloon } from "../../components/organisms/SignInBalloon/SignInBalloon";
import type { SignInBalloonHandle } from "../../components/organisms/SignInBalloon/SignInBalloon";
import { SignInForm } from "../../components/organisms/SignInForm/SignInForm";
import type {
    Secret,
    SignInError,
} from "../../components/organisms/SignInForm/SignInForm";
import { SignInTemplate } from "../../components/templates/SignInTemplate/SignInTemplate";
import { calm } from "../../state/motion";
import { useSession } from "../../state/SessionProvider";
import { useTitle } from "../../state/title";
import { messages } from "../../strings/messages";

/**
 * How long the balloon sags after a wrong password, in milliseconds.
 */
export const SAD_TIME = 1500;

/**
 * How long the balloon bounces before the inbox opens, in milliseconds,
 * which covers the time the server takes to answer.
 */
export const GLAD_TIME = 560;

/**
 * The codes of the server that the form tells as they are.
 */
const TOLD: SignInError[] = ["address", "password", "wrong", "throttled"];

/**
 * The sign-in screen, connected to the session.
 *
 * The balloon reacts to what happens, and only decorates: the form works
 * from the first moment, and nothing waits for an animation, except for the
 * bounce that covers the time the server takes to answer.
 */
export function SignInPage() {
    const { signIn, enter } = useSession();
    const [error, setError] = useState<SignInError>();
    const [attempt, setAttempt] = useState(0);
    const [busy, setBusy] = useState(false);
    const [secret, setSecret] = useState<Secret>();
    const [moment, setMoment] = useState<"sad" | "glad">();
    const balloon = useRef<SignInBalloonHandle>(null);
    const timer = useRef<number>(undefined);

    useTitle(messages.signIn.title);
    useEffect(() => () => window.clearTimeout(timer.current), []);

    /**
     * Plays a moment of the balloon for a while, then does what follows it.
     */
    const play = (next: "sad" | "glad", time: number, then?: () => void) => {
        window.clearTimeout(timer.current);
        setMoment(next);
        timer.current = window.setTimeout(() => {
            setMoment(undefined);
            then?.();
        }, time);
    };

    const fail = (code: SignInError) => {
        setError(code);
        setAttempt((count) => count + 1);
        play("sad", SAD_TIME);
    };

    const submit = async (address: string, password: string) => {
        if (!/^[^\s@]+@[^\s@]+$/.test(address)) return fail("address");
        if (!password) return fail("password");
        setBusy(true);
        try {
            const user = await signIn(address, password);
            setError(undefined);
            if (calm()) {
                enter(user);
            } else {
                play("glad", GLAD_TIME, () => enter(user));
            }
        } catch (failure) {
            setBusy(false);
            const code = (failure instanceof ApiError && failure.code) as
                SignInError | false;
            fail(code && TOLD.includes(code) ? code : "offline");
        }
    };

    const mood: Exclude<Mood, "asleep"> =
        moment ??
        (secret === "hidden" ? "shy" : secret === "shown" ? "peek" : "rest");

    return (
        <SignInTemplate
            balloon={<SignInBalloon ref={balloon} mood={mood} />}
            form={
                <SignInForm
                    onSubmit={submit}
                    error={error}
                    attempt={attempt}
                    busy={busy}
                    onLook={(point) => balloon.current?.lookAt(point)}
                    onSecret={setSecret}
                />
            }
        />
    );
}
