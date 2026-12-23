import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { message } from "../../../test/mail";
import { DeliveryDetails } from "./DeliveryDetails";

const step = (name: string) =>
    screen.getByText(name).closest("li") as HTMLElement;

describe("DeliveryDetails", () => {
    it("tells how the email was received, checked, routed and stored", () => {
        render(<DeliveryDetails message={message()} onRaw={() => {}} />);

        expect(
            screen.getByRole("complementary", { name: "Delivery details" }),
        ).toHaveTextContent("How it got here");
        expect(step("Received")).toHaveTextContent(
            "SMTP, port 2525, encrypted with STARTTLS",
        );
        expect(step("Checked")).toHaveTextContent(
            "SPFpassedDKIMpassedDMARCpassed",
        );
        expect(step("Routed")).toHaveTextContent('domain = "example.com"');
        expect(step("Stored")).toHaveTextContent("file_storage");
    });

    it("tells an email written in the web interface from one received over SMTP", () => {
        render(
            <DeliveryDetails
                message={message({
                    received: { protocol: "Web", port: null, encrypted: true },
                })}
                onRaw={() => {}}
            />,
        );

        expect(step("Received")).toHaveTextContent(
            "Web interface, encrypted with HTTPS",
        );
        expect(step("Received")).not.toHaveTextContent("SMTP");
    });

    it("tells checks that failed, and results that are neither", () => {
        render(
            <DeliveryDetails
                message={message({
                    checks: { spf: "softfail", dkim: "fail", dmarc: "pass" },
                    received: {
                        protocol: "SMTP",
                        port: null,
                        encrypted: false,
                    },
                })}
                onRaw={() => {}}
            />,
        );

        expect(step("Received")).toHaveTextContent("SMTP, not encrypted");
        expect(step("Checked")).toHaveTextContent(
            "SPFsoftfailDKIMfailedDMARCpassed",
        );
    });

    it("says what wasn't recorded for an email from before", () => {
        render(
            <DeliveryDetails
                message={message({ checks: null, received: null, route: null })}
                onRaw={() => {}}
            />,
        );

        expect(step("Received")).toHaveTextContent("Not recorded");
        expect(step("Checked")).toHaveTextContent(
            "Not checked when it arrived",
        );
        expect(step("Routed")).toHaveTextContent("Not recorded");
        expect(step("Stored")).toHaveTextContent("Not recorded");
    });

    it("ends with the way to the raw message", () => {
        const onRaw = vi.fn();
        render(<DeliveryDetails message={message()} onRaw={onRaw} />);

        fireEvent.click(
            screen.getByRole("button", { name: "View raw message" }),
        );

        expect(onRaw).toHaveBeenCalledTimes(1);
    });
});
