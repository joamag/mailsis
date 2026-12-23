import { act, render, screen } from "@testing-library/react";
import { useLayoutEffect } from "react";
import { describe, expect, it } from "vitest";
import { NORA, fakeApi } from "../test/api";
import { SessionProvider, useSession } from "./SessionProvider";
import type { SessionView } from "../api/types";

const kept: { session?: ReturnType<typeof useSession> } = {};

/**
 * Shows the session, and keeps it for the test to act on.
 */
function Probe() {
    const session = useSession();
    useLayoutEffect(() => {
        kept.session = session;
    });
    return (
        <output>{`${session.status} ${session.user?.address ?? ""}`}</output>
    );
}

const renderProvider = () =>
    render(
        <SessionProvider>
            <Probe />
        </SessionProvider>,
    );

describe("SessionProvider", () => {
    it("asks the server who is signed in when the app opens", async () => {
        fakeApi({ "GET /api/session": () => [200, NORA] });
        renderProvider();

        expect(screen.getByRole("status")).toHaveTextContent("checking");
        await screen.findByText("signedIn nora@example.com");
    });

    it("is signed out when the server knows no session", async () => {
        fakeApi({ "GET /api/session": () => [401, { error: "unauthorized" }] });
        renderProvider();

        await screen.findByText("signedOut");
    });

    it("signs in without entering, and enters when told", async () => {
        const requests = fakeApi({
            "GET /api/session": () => [401, { error: "unauthorized" }],
            "POST /api/session": () => [200, NORA],
            "DELETE /api/session": () => [200, {}],
        });
        renderProvider();
        await screen.findByText("signedOut");

        let user: SessionView | undefined;
        await act(async () => {
            user = await kept.session!.signIn("nora@example.com", "secret");
        });

        expect(user).toEqual(NORA);
        expect(screen.getByRole("status")).toHaveTextContent("signedOut");

        act(() => kept.session!.enter(user!));

        expect(screen.getByRole("status")).toHaveTextContent(
            "signedIn nora@example.com",
        );

        // Send the CSRF token of the session with the changes that follow
        await act(() => kept.session!.signOut());

        expect(screen.getByRole("status")).toHaveTextContent("signedOut");
        expect(requests.at(-1)?.method).toBe("DELETE");
    });

    it("signs out even when the server can't be reached", async () => {
        fakeApi({ "GET /api/session": () => [200, NORA] });
        renderProvider();
        await screen.findByText("signedIn nora@example.com");

        await act(() => kept.session!.signOut());

        expect(screen.getByRole("status")).toHaveTextContent("signedOut");
    });

    it("goes back to the sign-in when the session ended, asking the server for nothing", async () => {
        const requests = fakeApi({ "GET /api/session": () => [200, NORA] });
        renderProvider();
        await screen.findByText("signedIn nora@example.com");

        act(() => kept.session!.expire());

        expect(screen.getByRole("status")).toHaveTextContent("signedOut");
        expect(requests).toHaveLength(1);
    });

    it("gives back once, to the same user alone, what was being written as the session ended", async () => {
        fakeApi({ "GET /api/session": () => [200, NORA] });
        renderProvider();
        await screen.findByText("signedIn nora@example.com");
        const { hold } = kept.session!;

        act(() => hold("One"));
        act(() => kept.session!.expire());
        // Hold too what comes back once the sign-in shows, as from a refusal
        act(() => hold("Two"));
        expect(kept.session!.take()).toBeUndefined();
        act(() => hold("Two"));
        act(() => kept.session!.enter(NORA));

        expect(kept.session!.take()).toBe("Two");
        expect(kept.session!.take()).toBeUndefined();

        // Hold nothing for a mailbox from before the last sign-in
        act(() => hold("Late"));
        expect(kept.session!.take()).toBeUndefined();

        act(() => kept.session!.hold("For Nora"));
        act(() => kept.session!.expire());
        act(() =>
            kept.session!.enter({ ...NORA, address: "ravi@example.com" }),
        );
        expect(kept.session!.take()).toBeUndefined();
    });

    it("lets go of what was being written when told, and when the user signs out", async () => {
        fakeApi({ "GET /api/session": () => [200, NORA] });
        renderProvider();
        await screen.findByText("signedIn nora@example.com");

        act(() => kept.session!.hold("Saved"));
        act(() => kept.session!.hold());
        expect(kept.session!.take()).toBeUndefined();

        act(() => kept.session!.hold("Signed out"));
        await act(() => kept.session!.signOut());
        act(() => kept.session!.enter(NORA));
        expect(kept.session!.take()).toBeUndefined();
    });

    it("forgets the answer of the server once it is gone", async () => {
        let answer: (value: [number, unknown]) => void = () => {};
        fakeApi({
            "GET /api/session": () =>
                new Promise((resolve) => (answer = resolve)),
        });
        const { unmount } = renderProvider();
        unmount();

        await act(async () => answer([200, NORA]));

        expect(screen.queryByRole("status")).not.toBeInTheDocument();
    });

    it("forgets a refusal of the server once it is gone", async () => {
        let answer: (value: [number, unknown]) => void = () => {};
        fakeApi({
            "GET /api/session": () =>
                new Promise((resolve) => (answer = resolve)),
        });
        const { unmount } = renderProvider();
        unmount();

        await act(async () => answer([401, { error: "unauthorized" }]));

        expect(screen.queryByRole("status")).not.toBeInTheDocument();
    });

    it("is only read inside its provider", () => {
        expect(() => render(<Probe />)).toThrow(
            "useSession must be used inside a SessionProvider.",
        );
    });
});
