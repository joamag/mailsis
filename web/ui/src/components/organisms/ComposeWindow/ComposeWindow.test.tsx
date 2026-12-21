import { fireEvent, render, screen } from "@testing-library/react";
import { createRef } from "react";
import { describe, expect, it, vi } from "vitest";
import { emptyDraft } from "../../../state/draft";
import type { Draft, WindowState } from "../../../state/draft";
import { ComposeWindow } from "./ComposeWindow";
import styles from "./ComposeWindow.module.css";

const UPLOAD = {
    id: "u",
    name: "menu.pdf",
    content_type: "application/pdf",
    size: 2048,
};

/**
 * Renders the compose window with a draft, whose callbacks are spies.
 */
const renderWindow = (
    draft: Partial<Draft> = {},
    window: WindowState = "open",
    invalid = false,
) => {
    const props = {
        onChange: vi.fn(),
        onWindow: vi.fn(),
        onDiscard: vi.fn(),
        onSend: vi.fn(),
        onAttach: vi.fn(),
        onDetach: vi.fn(),
    };
    const view = render(
        <ComposeWindow
            draft={emptyDraft(draft)}
            window={window}
            invalid={invalid}
            people="people"
            {...props}
        />,
    );
    return { ...props, ...view };
};

const section = () => screen.getByRole("region", { name: "New message" });

describe("ComposeWindow", () => {
    it("shows a new email with its fields, named after its subject once it has one", () => {
        renderWindow();

        expect(section()).toHaveAttribute("data-compose");
        expect(
            screen.getByRole("button", { name: "New message" }),
        ).toBeInTheDocument();
        expect(screen.getByRole("combobox", { name: "To" })).toHaveAttribute(
            "list",
            "people",
        );
        expect(
            screen.getByRole("textbox", { name: "Subject" }),
        ).toBeInTheDocument();
        expect(
            screen.getByRole("textbox", { name: "Message" }),
        ).toBeInTheDocument();
        expect(screen.queryByRole("combobox", { name: "Cc" })).toBeNull();

        renderWindow({ subject: "Saturday" });

        expect(
            screen.getByRole("button", { name: "Saturday" }),
        ).toBeInTheDocument();
    });

    it("reports what is typed in each field", () => {
        const { onChange } = renderWindow({ copies: true });

        fireEvent.change(screen.getByRole("combobox", { name: "To" }), {
            target: { value: "ravi@example.com" },
        });
        fireEvent.change(screen.getByRole("combobox", { name: "Cc" }), {
            target: { value: "sofia@example.com" },
        });
        fireEvent.change(screen.getByRole("combobox", { name: "Bcc" }), {
            target: { value: "tomas@northpier.example" },
        });
        fireEvent.change(screen.getByRole("textbox", { name: "Subject" }), {
            target: { value: "Saturday" },
        });
        fireEvent.change(screen.getByRole("textbox", { name: "Message" }), {
            target: { value: "Fish." },
        });

        expect(onChange.mock.calls).toEqual([
            [{ to: "ravi@example.com" }],
            [{ cc: "sofia@example.com" }],
            [{ bcc: "tomas@northpier.example" }],
            [{ subject: "Saturday" }],
            [{ body: "Fish." }],
        ]);
        expect(screen.queryByRole("button", { name: "Cc and Bcc" })).toBeNull();
    });

    it("shows Cc and Bcc when asked", () => {
        const { onChange } = renderWindow();

        fireEvent.click(screen.getByRole("button", { name: "Cc and Bcc" }));

        expect(onChange).toHaveBeenCalledWith({ copies: true });
    });

    it("minimises and opens from its title and its button", () => {
        const { onWindow, unmount } = renderWindow();

        fireEvent.click(screen.getByRole("button", { name: "New message" }));
        fireEvent.click(screen.getByRole("button", { name: "Minimise" }));
        expect(onWindow.mock.calls).toEqual([["small"], ["small"]]);
        unmount();

        const small = renderWindow({}, "small");

        expect(section()).toHaveClass(styles.small);
        expect(screen.queryByRole("textbox")).toBeNull();

        fireEvent.click(screen.getByRole("button", { name: "New message" }));
        fireEvent.click(screen.getByRole("button", { name: "Open" }));
        expect(small.onWindow.mock.calls).toEqual([["open"], ["open"]]);
    });

    it("maximises over the app, and goes back from its button and the veil", () => {
        const { onWindow, unmount, container } = renderWindow();

        expect(container.querySelector(`.${styles.veil}`)).toBeNull();
        fireEvent.click(screen.getByRole("button", { name: "Make bigger" }));
        expect(onWindow).toHaveBeenCalledWith("big");
        unmount();

        const big = renderWindow({}, "big");

        expect(section()).toHaveClass(styles.big);
        fireEvent.click(screen.getByRole("button", { name: "Make smaller" }));
        fireEvent.click(big.container.querySelector(`.${styles.veil}`)!);
        expect(big.onWindow.mock.calls).toEqual([["open"], ["open"]]);
    });

    it("discards and sends from its buttons", () => {
        const { onDiscard, onSend } = renderWindow();

        fireEvent.click(screen.getByRole("button", { name: "Discard" }));
        fireEvent.click(screen.getByRole("button", { name: "Send" }));

        expect(onDiscard).toHaveBeenCalledOnce();
        expect(onSend).toHaveBeenCalledOnce();
    });

    it("sends on Ctrl or Cmd and Enter from any field, and not on Enter alone", () => {
        const { onSend } = renderWindow();
        const body = screen.getByRole("textbox", { name: "Message" });

        fireEvent.keyDown(body, { key: "Enter" });
        fireEvent.keyDown(body, { key: "Enter", ctrlKey: true });
        fireEvent.keyDown(screen.getByRole("combobox", { name: "To" }), {
            key: "Enter",
            metaKey: true,
        });

        expect(onSend).toHaveBeenCalledTimes(2);
    });

    it("asks for an address when it was refused, with the cursor in it", () => {
        renderWindow({}, "open", true);

        const to = screen.getByRole("combobox", { name: "To" });
        expect(to).toHaveFocus();
        expect(to).toHaveAttribute(
            "placeholder",
            "Add an address, such as name@example.com",
        );
    });

    it("lists its files with their size, each to remove", () => {
        const { onDetach } = renderWindow({ uploads: [UPLOAD] });

        expect(screen.getByRole("listitem")).toHaveTextContent("menu.pdf");
        expect(screen.getByRole("listitem")).toHaveTextContent("2 KB");

        fireEvent.click(
            screen.getByRole("button", { name: "Remove menu.pdf" }),
        );

        expect(onDetach).toHaveBeenCalledWith("u");
    });

    it("attaches the files picked", () => {
        const { onAttach, container } = renderWindow();
        const picker =
            container.querySelector<HTMLInputElement>("input[type=file]")!;
        const click = vi.spyOn(picker, "click");
        const file = new File(["menu"], "menu.pdf");

        fireEvent.click(screen.getByRole("button", { name: "Attach files" }));
        expect(click).toHaveBeenCalledOnce();

        fireEvent.change(picker, { target: { files: [file] } });
        fireEvent.change(picker, { target: { files: null } });

        expect(onAttach.mock.calls).toEqual([[[file]], [[]]]);
    });

    it("welcomes files dragged over it, and attaches them when dropped", () => {
        const { onAttach } = renderWindow();
        const file = new File(["menu"], "menu.pdf");

        fireEvent.dragOver(section(), { dataTransfer: { types: ["Text"] } });
        expect(section()).not.toHaveClass(styles.dragging);

        fireEvent.dragOver(section(), { dataTransfer: { types: ["Files"] } });
        expect(section()).toHaveClass(styles.dragging);

        fireEvent.dragLeave(section());
        expect(section()).not.toHaveClass(styles.dragging);

        fireEvent.drop(section(), { dataTransfer: { files: [] } });
        expect(onAttach).not.toHaveBeenCalled();

        fireEvent.dragOver(section(), { dataTransfer: { types: ["Files"] } });
        fireEvent.drop(section(), { dataTransfer: { files: [file] } });
        expect(onAttach).toHaveBeenCalledWith([file]);
        expect(section()).not.toHaveClass(styles.dragging);
    });

    it("hands its window over, to move its edges", () => {
        const ref = createRef<HTMLElement>();
        render(
            <ComposeWindow
                ref={ref}
                draft={emptyDraft()}
                window="open"
                invalid={false}
                onChange={() => {}}
                onWindow={() => {}}
                onDiscard={() => {}}
                onSend={() => {}}
                onAttach={() => {}}
                onDetach={() => {}}
            />,
        );

        expect(ref.current).toBe(section());
    });
});
