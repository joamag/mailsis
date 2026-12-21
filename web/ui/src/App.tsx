import { MailPage } from "./pages/MailPage/MailPage";
import { SignInPage } from "./pages/SignInPage/SignInPage";
import { DraftProvider } from "./state/DraftProvider";
import { MailProvider } from "./state/MailProvider";
import { PreferencesProvider } from "./state/PreferencesProvider";
import { useSession } from "./state/SessionProvider";
import { ToastProvider } from "./state/ToastProvider";

/**
 * The app: the sign-in screen, or the mailbox once signed in. Nothing shows
 * while the server is asked who is signed in, which takes a moment.
 */
export function App() {
    const { status } = useSession();
    if (status === "checking") return null;
    if (status === "signedOut") return <SignInPage />;
    return (
        <PreferencesProvider>
            <ToastProvider>
                <MailProvider>
                    <DraftProvider>
                        <MailPage />
                    </DraftProvider>
                </MailProvider>
            </ToastProvider>
        </PreferencesProvider>
    );
}
