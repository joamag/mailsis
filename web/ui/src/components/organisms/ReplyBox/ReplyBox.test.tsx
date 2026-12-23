import { fireEvent, render, screen } from "@testing-library/react";
import { createRef } from "react";
import { describe, expect, it, vi } from "vitest";
import { emptyDraft } from "../../../state/draft";
import type { Draft } from "../../../state/draft";
import { ReplyBox } from "./ReplyBox";

const ME = { name: "Nora Vale", address: "nora@example.com" };

/**
 * A reply to Tomás being written in place.
 */
const reply = (fields: Partial<Draft> = {}): Draft =>
    emptyDraft({
        to: "Tomás Reis <tomas@northpier.example>",
        mode: "reply",
        thread: "menu",
        inline: true,
        ...fields,
    });

/**
 * Renders the box under the conversation about the menu, whose callbacks are spies.
 */
const renderBox = (
    draft?: Draft,
    others = ["Sofia Marchetti"],
    invalid = false,
    to = ["Tomás Reis"],
    sender?: string,
) => {
    const props = {
        onReply: vi.fn(),
        onChange: vi.fn(),
        onSend: vi.fn(),
        onPop: vi.fn(),
        onDiscard: vi.fn(),
    };
    const view = render(
        <ReplyBox
            me={ME}
            to={to}
            sender={sender}
            others={others}
            draft={draft}
            invalid={invalid}
            people="people"
            {...props}
        />,
    );
    return { ...props, ...view };
};

describe("ReplyBox", () => {
    it("folded, says who the reply goes to, with Reply all and Forward beside it", () => {
        const { onReply } = renderBox();

        const field = screen.getByRole("button", {
            name: /Reply to Tomás Reis/,
        });
        expect(field).toHaveTextContent("R");

        fireEvent.click(field);
        fireEvent.click(screen.getByRole("button", { name: "Reply all" }));
        fireEvent.click(screen.getByRole("button", { name: "Forward" }));

        expect(onReply.mock.calls).toEqual([["reply"], ["all"], ["forward"]]);
    });

    it("leaves Reply all out when there is nobody else", () => {
        renderBox(undefined, []);

        expect(screen.queryByRole("button", { name: "Reply all" })).toBeNull();
    });

    it.each([
        ["reply", "Your reply to Tomás Reis, not sent yet"],
        ["all", "Your reply all to Tomás Reis, not sent yet"],
        ["forward", "Your forward, not sent yet"],
    ] as const)(
        "folded with a %s, says it isn't sent yet, and opens it again",
        (mode, text) => {
            const { onReply } = renderBox(reply({ mode, folded: true }));

            fireEvent.click(
                screen.getByRole("button", { name: new RegExp(text) }),
            );

            expect(onReply).toHaveBeenCalledWith(mode);
        },
    );

    it("open, switches between the three ways to answer", () => {
        const { onReply } = renderBox(reply({ body: "Fish." }));

        const modes = screen.getByRole("group", {
            name: "Reply, reply all or forward",
        });
        expect(modes).toHaveTextContent("ReplyReply allForward");
        expect(
            screen.getByRole("button", { name: "Reply", pressed: true }),
        ).toBeInTheDocument();
        expect(screen.getByRole("region", { name: "Reply" })).toHaveAttribute(
            "data-reply",
        );

        fireEvent.click(screen.getByRole("button", { name: "Reply all" }));

        expect(onReply).toHaveBeenCalledWith("all");
    });

    it("names who a reply goes to, and everyone a reply all goes to", () => {
        const { unmount } = renderBox(reply());
        expect(screen.getByText("To Tomás Reis")).toBeInTheDocument();
        unmount();

        renderBox(reply({ mode: "all" }), ["Sofia Marchetti", "Ravi Menon"]);
        expect(
            screen.getByText(
                "To Tomás Reis, Cc Sofia Marchetti and Ravi Menon",
            ),
        ).toBeInTheDocument();
    });

    it("names everyone a reply goes to, folded and open", () => {
        const all = ["Bo", "Cy", "di@b.example"];
        const { unmount } = renderBox(undefined, [], false, all);
        expect(
            screen.getByRole("button", {
                name: /Reply to Bo, Cy and di@b\.example/,
            }),
        ).toBeInTheDocument();
        unmount();

        renderBox(reply(), [], false, all);
        expect(
            screen.getByText("To Bo, Cy and di@b.example"),
        ).toBeInTheDocument();
    });

    it("warns that a reply goes to another address than the sender's, as the box takes the cursor", () => {
        const to = ["Ana Costa <ana@evil.example>", "copy@evil.example"];
        renderBox(reply(), [], false, to, "ana@corp.example");

        const warning =
            "Replies go to another address than the sender's, ana@corp.example.";
        expect(screen.getByRole("note")).toHaveTextContent(warning);
        const body = screen.getByRole("textbox", { name: "Reply" });
        expect(body).toHaveFocus();
        expect(body).toHaveAccessibleDescription(
            `To Ana Costa <ana@evil.example> and copy@evil.example ${warning}`,
        );
    });

    it("warns of nothing in a forward, nor when a reply goes to the sender", () => {
        const { unmount } = renderBox(reply());
        expect(screen.queryByRole("note")).toBeNull();
        expect(
            screen.getByRole("textbox", { name: "Reply" }),
        ).toHaveAccessibleDescription("To Tomás Reis");
        unmount();

        renderBox(
            reply({ mode: "forward", to: "" }),
            [],
            false,
            ["copy@evil.example"],
            "ana@corp.example",
        );
        expect(screen.queryByRole("note")).toBeNull();
    });

    it("leaves Reply all out of the switch when there is nobody else", () => {
        renderBox(reply(), []);

        expect(screen.getByRole("group")).toHaveTextContent("ReplyForward");
    });

    it("takes the text, with the cursor at its end", () => {
        const { onChange } = renderBox(reply({ body: "Fish." }));
        const body = screen.getByRole("textbox", { name: "Reply" });

        expect(body).toHaveFocus();
        expect(body).toHaveAttribute("placeholder", "Write your reply");
        expect((body as HTMLTextAreaElement).selectionStart).toBe(5);

        fireEvent.change(body, { target: { value: "Fish for all." } });

        expect(onChange).toHaveBeenCalledWith({ body: "Fish for all." });
    });

    it("forwards to who is typed, with the cursor there first, quoting the email", () => {
        const { onChange } = renderBox(
            reply({ mode: "forward", to: "", quote: "Forwarded text" }),
        );
        const to = screen.getByRole("combobox", { name: "To" });

        expect(to).toHaveFocus();
        expect(to).toHaveAttribute("placeholder", "Who should get it?");
        expect(to).toHaveAttribute("list", "people");
        expect(screen.getByLabelText("The forwarded email")).toHaveTextContent(
            "Forwarded text",
        );
        expect(
            screen.getByRole("textbox", { name: "Forward" }),
        ).toHaveAttribute("placeholder", "Add a note, if you like");

        fireEvent.change(to, { target: { value: "ravi@example.com" } });

        expect(onChange).toHaveBeenCalledWith({ to: "ravi@example.com" });
    });

    it("puts the cursor in the text of a forward that has its address", () => {
        renderBox(reply({ mode: "forward", to: "ravi@example.com" }));

        expect(screen.getByRole("textbox", { name: "Forward" })).toHaveFocus();
    });

    it("asks for an address when a forward's was refused", () => {
        renderBox(reply({ mode: "forward", to: "" }), [], true);

        const to = screen.getByRole("combobox", { name: "To" });
        expect(to).toHaveAttribute("aria-invalid", "true");
        expect(to).toHaveAttribute(
            "placeholder",
            "Add an address, such as name@example.com",
        );
    });

    it("sends from its button and on Ctrl or Cmd and Enter, and not on Enter alone", () => {
        const { onSend } = renderBox(reply());
        const body = screen.getByRole("textbox", { name: "Reply" });

        fireEvent.click(screen.getByRole("button", { name: "Send" }));
        fireEvent.keyDown(body, { key: "Enter" });
        fireEvent.keyDown(body, { key: "Enter", ctrlKey: true });
        fireEvent.keyDown(body, { key: "Enter", metaKey: true });

        expect(onSend).toHaveBeenCalledTimes(3);
    });

    it("pops out into the compose window, and discards", () => {
        const { onPop, onDiscard } = renderBox(reply());

        fireEvent.click(
            screen.getByRole("button", { name: "Open in the compose window" }),
        );
        fireEvent.click(screen.getByRole("button", { name: "Discard" }));

        expect(onPop).toHaveBeenCalledOnce();
        expect(onDiscard).toHaveBeenCalledOnce();
    });

    it("grows with its text, up to a height", () => {
        const scroll = vi
            .spyOn(HTMLElement.prototype, "scrollHeight", "get")
            .mockReturnValue(1000);
        const { rerender } = renderBox(reply());
        const body = screen.getByRole("textbox", { name: "Reply" });

        expect(body.style.height).toBe("440px");

        scroll.mockReturnValue(120);
        rerender(
            <ReplyBox
                me={ME}
                to={["Tomás Reis"]}
                others={[]}
                draft={reply({ body: "Fish." })}
                invalid={false}
                onReply={() => {}}
                onChange={() => {}}
                onSend={() => {}}
                onPop={() => {}}
                onDiscard={() => {}}
            />,
        );

        expect(body.style.height).toBe("122px");
    });

    it("hands its open box over, which the compose window grows out of", () => {
        const ref = createRef<HTMLElement>();
        render(
            <ReplyBox
                ref={ref}
                me={ME}
                to={["Tomás Reis"]}
                others={[]}
                draft={reply()}
                invalid={false}
                onReply={() => {}}
                onChange={() => {}}
                onSend={() => {}}
                onPop={() => {}}
                onDiscard={() => {}}
            />,
        );

        expect(ref.current).toBe(screen.getByRole("region", { name: "Reply" }));
    });
});
