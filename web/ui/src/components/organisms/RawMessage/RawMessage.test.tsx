import { act, fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { RawMessage } from "./RawMessage";

const RAW =
    "From: Tomás <tomas@northpier.example>\r\nSubject: Menu\r\n\tfor Saturday\r\n\r\nSee you: at eight";

describe("RawMessage", () => {
    it("shows the source over the whole window, with its subject and size", () => {
        render(
            <RawMessage
                subject="Menu for Saturday"
                raw={RAW}
                onClose={() => {}}
            />,
        );

        const dialog = screen.getByRole("dialog", { name: "Raw message" });
        expect(dialog).toHaveAttribute("aria-modal", "true");
        expect(
            screen.getByRole("heading", { name: "Menu for Saturday" }),
        ).toBeInTheDocument();
        expect(dialog).toHaveTextContent(
            `Raw message, ${new TextEncoder().encode(RAW).length} bytes`,
        );
        expect(dialog.querySelector("pre")?.textContent).toBe(RAW);
    });

    it("marks the names of the headers, and nothing in the body", () => {
        const { container } = render(
            <RawMessage subject="Menu" raw={RAW} onClose={() => {}} />,
        );

        const names = [...container.querySelectorAll("pre b")].map(
            (name) => name.textContent,
        );
        expect(names).toEqual(["From:", "Subject:"]);
    });

    it("shows a source with no body as it is", () => {
        const { container } = render(
            <RawMessage subject="Menu" raw="Subject: Hi" onClose={() => {}} />,
        );

        expect(container.querySelector("pre")?.textContent).toBe("Subject: Hi");
    });

    it("says it is loading until the source comes", () => {
        render(<RawMessage subject="Menu" onClose={() => {}} />);

        expect(screen.getByRole("dialog")).toHaveTextContent("Loading");
    });

    it("takes the cursor, so that the source can be scrolled with the keys", () => {
        const { container } = render(
            <RawMessage subject="Menu" raw={RAW} onClose={() => {}} />,
        );

        expect(container.querySelector("pre")).toHaveFocus();
    });

    it("copies the source", async () => {
        const writeText = vi.fn(async () => {});
        vi.stubGlobal("navigator", { clipboard: { writeText } });
        render(<RawMessage subject="Menu" raw={RAW} onClose={() => {}} />);

        await act(async () => {
            fireEvent.click(screen.getByRole("button", { name: "Copy" }));
        });

        expect(writeText).toHaveBeenCalledWith(RAW);
        expect(
            screen.getByRole("button", { name: "Copied" }),
        ).toBeInTheDocument();
    });

    it("selects the source where it can't be copied", async () => {
        vi.stubGlobal("navigator", {
            clipboard: {
                writeText: async () => {
                    throw new Error("denied");
                },
            },
        });
        const selectAllChildren = vi.fn();
        vi.spyOn(window, "getSelection").mockReturnValue({
            selectAllChildren,
        } as unknown as Selection);
        const { container } = render(
            <RawMessage subject="Menu" onClose={() => {}} />,
        );

        await act(async () => {
            fireEvent.click(screen.getByRole("button", { name: "Copy" }));
        });

        expect(selectAllChildren).toHaveBeenCalledWith(
            container.querySelector("pre"),
        );
        expect(
            screen.getByRole("button", {
                name: "Selected, press Ctrl or Cmd C",
            }),
        ).toBeInTheDocument();
    });

    it("closes", () => {
        const onClose = vi.fn();
        render(<RawMessage subject="Menu" raw={RAW} onClose={onClose} />);

        fireEvent.click(screen.getByRole("button", { name: "Close" }));

        expect(onClose).toHaveBeenCalledTimes(1);
    });
});
