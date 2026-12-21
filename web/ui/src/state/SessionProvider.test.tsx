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

        // The CSRF token of the session is sent with the changes that follow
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
