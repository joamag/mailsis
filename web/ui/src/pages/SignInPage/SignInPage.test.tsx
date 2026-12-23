import {
    act,
    fireEvent,
    render,
    screen,
    waitFor,
} from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import balloonStyles from "../../components/atoms/Balloon/Balloon.module.css";
import { SessionProvider, useSession } from "../../state/SessionProvider";
import { NORA, fakeApi } from "../../test/api";
import { GLAD_TIME, SAD_TIME, SignInPage } from "./SignInPage";

/**
 * Tells who is signed in, next to the page.
 */
function Status() {
    const { status, user } = useSession();
    return <output>{`${status} ${user?.name ?? ""}`}</output>;
}

const renderPage = () =>
    render(
        <SessionProvider>
            <SignInPage />
            <Status />
        </SessionProvider>,
    );

const balloon = (container: HTMLElement) => container.querySelector("main svg");

const signIn = (address: string, password: string) => {
    fireEvent.change(screen.getByLabelText("Email address"), {
        target: { value: address },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
        target: { value: password },
    });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
};

/**
 * A server where only Nora's password is right.
 */
const server = () =>
    fakeApi({
        "GET /api/session": () => [401, { error: "unauthorized" }],
        "POST /api/session": (body) =>
            (body as { password: string }).password === "secret"
                ? [200, NORA]
                : [400, { error: "wrong" }],
    });

/**
 * Lets the timers of the page run, as the time of a moment passes.
 */
const pass = (time: number) => act(() => vi.advanceTimersByTime(time));

describe("SignInPage", () => {
    it("names the window after the sign-in", async () => {
        server();
        renderPage();

        await waitFor(() => expect(document.title).toBe("Sign in · Mailsis"));
    });

    it("bounces and then enters when the password is right", async () => {
        server();
        const { container } = renderPage();
        await screen.findByText("signedOut");
        vi.useFakeTimers();

        signIn("nora@example.com", "secret");
        await act(async () => {});

        expect(balloon(container)).toHaveClass(balloonStyles.glad);
        expect(screen.getByRole("button", { name: "Sign in" })).toBeDisabled();
        expect(screen.getByRole("status")).toHaveTextContent("signedOut");

        pass(GLAD_TIME);

        expect(screen.getByRole("status")).toHaveTextContent(
            "signedIn Nora Vale",
        );
    });

    it("enters at once with reduced motion", async () => {
        server();
        vi.stubGlobal("matchMedia", () => ({ matches: true }));
        renderPage();
        await screen.findByText("signedOut");

        signIn("nora@example.com", "secret");

        await screen.findByText("signedIn Nora Vale");
    });

    it("sags and clears the password when it is wrong, then puffs back up", async () => {
        server();
        const { container } = renderPage();
        await screen.findByText("signedOut");
        vi.useFakeTimers();

        signIn("nora@example.com", "guess");
        await act(async () => {});

        expect(screen.getByRole("alert")).toHaveTextContent(
            "That address and password don't match. Try again.",
        );
        expect(screen.getByLabelText("Password")).toHaveValue("");
        expect(balloon(container)).toHaveClass(balloonStyles.sad);
        expect(screen.getByRole("button", { name: "Sign in" })).toBeEnabled();

        pass(SAD_TIME);

        expect(balloon(container)).not.toHaveClass(balloonStyles.sad);
    });

    it.each([
        ["nora", "secret", "Enter your full email address"],
        ["nora@", "secret", "Enter your full email address"],
        ["nora@example.com", "", "Enter your password."],
    ])(
        "refuses %s with '%s' before asking the server",
        async (address, password, text) => {
            const requests = server();
            renderPage();
            await screen.findByText("signedOut");

            signIn(address, password);

            expect(screen.getByRole("alert")).toHaveTextContent(text);
            expect(
                requests.filter((request) => request.method === "POST"),
            ).toHaveLength(0);
        },
    );

    it.each([
        [429, { error: "throttled" }, "Too many tries with this address."],
        [500, { error: "internal" }, "Mailsis can't be reached."],
        [400, { error: "address" }, "Enter your full email address"],
    ])("tells a refusal %i of the server", async (status, body, text) => {
        fakeApi({
            "GET /api/session": () => [401, { error: "unauthorized" }],
            "POST /api/session": () => [status, body],
        });
        renderPage();
        await screen.findByText("signedOut");

        signIn("nora@example.com", "secret");

        await waitFor(() =>
            expect(screen.getByRole("alert")).toHaveTextContent(text),
        );
    });

    it("tells a server that can't be reached", async () => {
        server();
        renderPage();
        await screen.findByText("signedOut");
        vi.stubGlobal(
            "fetch",
            vi.fn(async () => {
                throw new TypeError("Failed to fetch");
            }),
        );

        signIn("nora@example.com", "secret");

        await waitFor(() =>
            expect(screen.getByRole("alert")).toHaveTextContent(
                "Mailsis can't be reached.",
            ),
        );
    });

    it("hides its eyes behind the cloud while the password is typed, and peeks when it is shown", async () => {
        server();
        const { container } = renderPage();
        await screen.findByText("signedOut");

        fireEvent.focus(screen.getByLabelText("Password"));
        expect(balloon(container)).toHaveClass(balloonStyles.shy);

        fireEvent.click(
            screen.getByRole("button", { name: "Show the password" }),
        );
        expect(balloon(container)).toHaveClass(balloonStyles.peek);

        fireEvent.blur(screen.getByLabelText("Password"));
        expect(balloon(container)).toHaveClass(balloonStyles.rest);
    });

    it("looks at the end of the address as it is typed", async () => {
        server();
        const { container } = renderPage();
        await screen.findByText("signedOut");
        const drawing = balloon(container)!.parentElement!;
        drawing.getBoundingClientRect = () =>
            ({ left: 0, top: 0, width: 200, height: 200 }) as DOMRect;

        fireEvent.change(screen.getByLabelText("Email address"), {
            target: { value: "nora" },
        });

        expect(
            container.querySelector(`.${balloonStyles.look}`),
        ).not.toHaveStyle({ transform: "translate(0px, 0px)" });
    });

    it("stops its moments when it leaves", async () => {
        server();
        const { unmount } = renderPage();
        await screen.findByText("signedOut");
        vi.useFakeTimers();
        signIn("nora", "secret");
        expect(vi.getTimerCount()).toBe(1);

        unmount();

        expect(vi.getTimerCount()).toBe(0);
    });
});
