import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { DeliveryView } from "../../../api/types";
import { NOW, message } from "../../../test/mail";
import { SentDetails } from "./SentDetails";

const ME = "nora@example.com";

/**
 * A delivery to Tomás, delivered to his server unless told otherwise.
 */
const delivery = (fields: Partial<DeliveryView> = {}): DeliveryView => ({
    recipient: "tomas@northpier.example",
    state: "delivered",
    reason: "",
    next_try: 0,
    give_up: 0,
    host: "mx.northpier.example",
    encrypted: true,
    ...fields,
});

const renderDetails = (
    deliveries: DeliveryView[],
    signed: string | null = null,
) =>
    render(
        <SentDetails
            message={message({ signed, deliveries })}
            me={ME}
            now={NOW}
            onRaw={() => {}}
        />,
    );

describe("SentDetails", () => {
    it("tells it was accepted from the user and signed for their domain", () => {
        renderDetails([delivery()], "example.com");

        expect(screen.getByRole("complementary")).toHaveTextContent(
            "How it was sent",
        );
        expect(screen.getByText(`From ${ME}, signed in`)).toBeInTheDocument();
        expect(screen.getByText("DKIM, for example.com")).toBeInTheDocument();
    });

    it("tells when it wasn't signed", () => {
        renderDetails([delivery()]);

        expect(screen.getByText("Not signed")).toBeInTheDocument();
    });

    it("tells the server each recipient's copy went to, and how", () => {
        renderDetails([
            delivery(),
            delivery({ recipient: "a@b", host: "mx.b", encrypted: false }),
            delivery({ recipient: "ravi@localhost", host: "Mailsis" }),
        ]);

        expect(screen.getByText("Delivered")).toBeInTheDocument();
        expect(
            screen.getByText(
                "To mx.northpier.example, encrypted with STARTTLS",
            ),
        ).toBeInTheDocument();
        expect(screen.getByText("To mx.b, not encrypted")).toBeInTheDocument();
        expect(
            screen.getByText("Delivered to a Mailsis user"),
        ).toBeInTheDocument();
    });

    it("tells it waits for the other server while it is on its way", () => {
        renderDetails([delivery(), delivery({ state: "sending" })]);

        expect(screen.getByText("Sending")).toBeInTheDocument();
        expect(
            screen.getByText("Waiting for the other server"),
        ).toBeInTheDocument();
    });

    it("tells why it is tried again, and when", () => {
        renderDetails([
            delivery({
                state: "retrying",
                reason: "The other server is busy",
                next_try: NOW + 15 * 60 * 1000,
                give_up: new Date(2026, 11, 23).getTime(),
            }),
        ]);

        expect(screen.getByText("Trying again")).toBeInTheDocument();
        expect(
            screen.getByText(
                "The other server is busy. Next try in 15 minutes, until 23 December.",
            ),
        ).toBeInTheDocument();
    });

    it("tells why it wasn't delivered, and shows the raw message", () => {
        const onRaw = vi.fn();
        render(
            <SentDetails
                message={message({
                    deliveries: [
                        delivery({ state: "failed", reason: "No such user" }),
                    ],
                })}
                me={ME}
                now={NOW}
                onRaw={onRaw}
            />,
        );

        expect(screen.getByText("Not delivered")).toBeInTheDocument();
        expect(screen.getByText("No such user")).toBeInTheDocument();

        fireEvent.click(
            screen.getByRole("button", { name: "View raw message" }),
        );

        expect(onRaw).toHaveBeenCalledOnce();
    });
});
