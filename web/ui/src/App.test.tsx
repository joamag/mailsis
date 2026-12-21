import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { App } from "./App";
import { SessionProvider } from "./state/SessionProvider";
import { NORA, fakeApi } from "./test/api";

const renderApp = () =>
    render(
        <SessionProvider>
            <App />
        </SessionProvider>,
    );

describe("App", () => {
    it("shows nothing while it asks who is signed in", () => {
        fakeApi({ "GET /api/session": () => new Promise(() => {}) });
        const { container } = renderApp();

        expect(container).toBeEmptyDOMElement();
    });

    it("opens on the sign-in screen when nobody is signed in", async () => {
        fakeApi({ "GET /api/session": () => [401, { error: "unauthorized" }] });
        renderApp();

        expect(
            await screen.findByRole("heading", { name: "Sign in" }),
        ).toBeInTheDocument();
    });

    it("opens on the mailbox when signed in", async () => {
        fakeApi({
            "GET /api/session": () => [200, NORA],
            "GET /api/counts": () => [200, { folders: {}, kinds: {} }],
            "GET /api/conversations": () => [
                200,
                { total: 0, conversations: [] },
            ],
        });
        renderApp();

        expect(
            await screen.findByRole("navigation", { name: "Folders" }),
        ).toBeInTheDocument();
        expect(await screen.findByText("Nothing here")).toBeInTheDocument();
    });
});
