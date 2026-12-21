import { createContext, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { api, keepCsrf } from "../api/client";
import type { SessionView } from "../api/types";

/**
 * Whether the user is signed in: still being asked when the app opens, out, or in.
 */
export type SessionStatus = "checking" | "signedOut" | "signedIn";

type Sessioning = {
    status: SessionStatus;
    /**
     * The signed-in user, once in.
     */
    user?: SessionView;
    /**
     * Asks the server to sign in, without entering yet, so that the sign-in
     * screen can play its moment first. Fails with the code of the server.
     */
    signIn: (address: string, password: string) => Promise<SessionView>;
    /**
     * Enters the mailbox of a user who signed in.
     */
    enter: (user: SessionView) => void;
    /**
     * Signs out, back to the sign-in screen.
     */
    signOut: () => Promise<void>;
};

const SessionContext = createContext<Sessioning | null>(null);

type Props = {
    children: ReactNode;
};

/**
 * Holds who is signed in, asking the server once when the app opens.
 */
export function SessionProvider({ children }: Props) {
    const [status, setStatus] = useState<SessionStatus>("checking");
    const [user, setUser] = useState<SessionView>();

    useEffect(() => {
        let current = true;
        api.session().then(
            (session) => {
                if (!current) return;
                keepCsrf(session.csrf, session.address);
                setUser(session);
                setStatus("signedIn");
            },
            () => {
                if (current) setStatus("signedOut");
            },
        );
        return () => {
            current = false;
        };
    }, []);

    const sessioning = useMemo<Sessioning>(
        () => ({
            status,
            user,
            signIn: async (address, password) => {
                const session = await api.signIn(address, password);
                keepCsrf(session.csrf, session.address);
                return session;
            },
            enter: (session) => {
                setUser(session);
                setStatus("signedIn");
            },
            signOut: async () => {
                await api.signOut().catch(() => undefined);
                keepCsrf("");
                setUser(undefined);
                setStatus("signedOut");
            },
        }),
        [status, user],
    );

    return <SessionContext value={sessioning}>{children}</SessionContext>;
}

/**
 * Who is signed in, and the ways to sign in and out.
 */
export function useSession(): Sessioning {
    const sessioning = useContext(SessionContext);
    if (!sessioning) {
        throw new Error("useSession must be used inside a SessionProvider.");
    }
    return sessioning;
}
