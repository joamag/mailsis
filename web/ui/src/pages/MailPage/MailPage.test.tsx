import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SessionProvider } from "../../state/SessionProvider";
import { NORA, fakeApi } from "../../test/api";
import { MailPage } from "./MailPage";

describe("MailPage", () => {
    it("names the user and signs out", async () => {
        const requests = fakeApi({
            "GET /api/session": () => [200, NORA],
            "DELETE /api/session": () => [200, {}],
        });
        render(
            <SessionProvider>
                <MailPage />
            </SessionProvider>,
        );
        await screen.findByText("Nora Vale");

        fireEvent.click(screen.getByRole("button", { name: "Sign out" }));

        await screen.findByRole("button", { name: "Sign out" });
        expect(requests.some((request) => request.method === "DELETE")).toBe(
            true,
        );
    });
});
