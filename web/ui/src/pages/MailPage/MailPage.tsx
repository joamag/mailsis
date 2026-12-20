import { Logo } from "../../components/atoms/Logo/Logo";
import { TextButton } from "../../components/atoms/TextButton/TextButton";
import { useSession } from "../../state/SessionProvider";
import { useTitle } from "../../state/title";

/**
 * The mailbox of the signed-in user.
 */
export function MailPage() {
    const { user, signOut } = useSession();
    useTitle("Inbox");

    return (
        <main
            style={{
                display: "flex",
                alignItems: "center",
                gap: 16,
                padding: 16,
            }}
        >
            <Logo />
            <span style={{ flex: 1 }}>{user?.name}</span>
            <TextButton label="Sign out" icon="signOut" onClick={signOut} />
        </main>
    );
}
