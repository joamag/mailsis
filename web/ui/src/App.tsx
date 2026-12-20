import { MailPage } from "./pages/MailPage/MailPage";
import { SignInPage } from "./pages/SignInPage/SignInPage";
import { useSession } from "./state/SessionProvider";

/**
 * The app: the sign-in screen, or the mailbox once signed in. Nothing shows
 * while the server is asked who is signed in, which takes a moment.
 */
export function App() {
    const { status } = useSession();
    if (status === "checking") return null;
    return status === "signedIn" ? <MailPage /> : <SignInPage />;
}
