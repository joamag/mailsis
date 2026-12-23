import {
    createContext,
    useCallback,
    useContext,
    useEffect,
    useMemo,
    useRef,
    useState,
} from "react";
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
    /**
     * Goes back to the sign-in screen as the session ended by itself, with
     * what was being written waiting for the same user.
     */
    expire: () => void;
    /**
     * Keeps what the user is writing, should the session end before the
     * server has it, or lets go of it without anything.
     */
    hold: (writing?: unknown) => void;
    /**
     * Takes back what the user was writing as their session ended, once.
     */
    take: () => unknown;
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
    const [visit, setVisit] = useState(0);
    const visits = useRef(0);
    const held = useRef<{ address: string; writing: unknown }>(undefined);

    /**
     * Shows the sign-in screen, with nothing left of the session.
     */
    const leave = useCallback(() => {
        keepCsrf("");
        setUser(undefined);
        setStatus("signedOut");
    }, []);

    // Never change holding and taking while the same user is in, and hold
    // nothing for a mailbox that is behind another sign-in
    const address = user?.address;
    const hold = useCallback(
        (writing?: unknown) => {
            if (!address || visit !== visits.current) return;
            held.current = writing ? { address, writing } : undefined;
        },
        [address, visit],
    );
    const take = useCallback(() => {
        const writing =
            held.current?.address === address
                ? held.current?.writing
                : undefined;
        held.current = undefined;
        return writing;
    }, [address]);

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
                visits.current += 1;
                setVisit(visits.current);
                setUser(session);
                setStatus("signedIn");
            },
            signOut: async () => {
                await api.signOut().catch(() => undefined);
                held.current = undefined;
                leave();
            },
            expire: leave,
            hold,
            take,
        }),
        [status, user, leave, hold, take],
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
