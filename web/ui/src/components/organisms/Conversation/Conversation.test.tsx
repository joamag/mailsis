import { fireEvent, render, screen } from "@testing-library/react";
import type { ComponentProps } from "react";
import { describe, expect, it, vi } from "vitest";
import type { ConversationView, DeliveryView } from "../../../api/types";
import { NOW, message } from "../../../test/mail";
import { Conversation, checkedOf, verdictOf } from "./Conversation";

const ME = { address: "nora@example.com", name: "Nora Vale" };

const NORA = { name: "Nora Vale", address: "nora@example.com" };

/**
 * A delivery of the user's email to Tomás, delivered unless told otherwise.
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

/**
 * An email the user sent, delivered as told.
 */
const sent = (...deliveries: DeliveryView[]) =>
    message({ id: "sent", from: NORA, deliveries });

const view = (...messages: ConversationView["messages"]): ConversationView => ({
    thread: "menu",
    messages,
    earlier: 0,
});

const renderConversation = (
    props: Partial<ComponentProps<typeof Conversation>> = {},
) => {
    const handlers = { onInfo: vi.fn(), onRaw: vi.fn(), onPreview: vi.fn() };
    const result = render(
        <Conversation
            conversation={view(message())}
            me={ME}
            now={NOW}
            info={false}
            {...handlers}
            {...props}
        />,
    );
    return { ...result, ...handlers };
};

describe("checkedOf", () => {
    it("is the newest email that isn't the user's own", () => {
        const first = message({ id: "1" });
        const second = message({ id: "2" });
        const own = message({ id: "3", from: NORA });

        expect(checkedOf(view(first, second, own), ME.address)).toBe(second);
        expect(checkedOf(view(own), ME.address)).toBeUndefined();
    });
});

describe("verdictOf", () => {
    it("verifies a sender that passed every check", () => {
        expect(verdictOf(message())).toBe("verified");
    });

    it("fails a sender that failed any check", () => {
        expect(
            verdictOf(
                message({
                    checks: { spf: "pass", dkim: "fail", dmarc: "pass" },
                }),
            ),
        ).toBe("failed");
    });

    it("doesn't tell of a sender that wasn't checked, or only in part", () => {
        expect(verdictOf(message({ checks: null }))).toBe("unchecked");
        expect(
            verdictOf(
                message({
                    checks: { spf: "softfail", dkim: "pass", dmarc: "pass" },
                }),
            ),
        ).toBe("unchecked");
        expect(verdictOf(undefined)).toBe("unchecked");
    });
});

describe("Conversation", () => {
    it("shows the subject, and the paragraphs of each email", () => {
        renderConversation();

        expect(
            screen.getByRole("heading", { name: "Menu for Saturday" }),
        ).toBeInTheDocument();
        expect(
            screen.getByText("Perfect. Then this is the plan.").tagName,
        ).toBe("P");
        expect(screen.getByText("See you at eight!").tagName).toBe("P");
    });

    it("names a conversation without a subject", () => {
        renderConversation({ conversation: view(message({ subject: "" })) });

        expect(
            screen.getByRole("heading", { name: "(no subject)" }),
        ).toBeInTheDocument();
    });

    it("says a sender is verified, which opens the delivery details", () => {
        const { onInfo } = renderConversation();

        const verdict = screen.getByRole("button", { name: "Verified sender" });
        expect(verdict).toHaveAttribute("aria-pressed", "false");
        fireEvent.click(verdict);

        expect(onInfo).toHaveBeenCalledTimes(1);
        expect(
            screen.queryByRole("complementary", { name: "Delivery details" }),
        ).not.toBeInTheDocument();
    });

    it("shows the delivery details, whose raw message is the one checked", () => {
        const checked = message({ id: "checked" });
        const { onRaw } = renderConversation({
            conversation: view(checked, message({ id: "own", from: NORA })),
            info: true,
        });

        expect(
            screen.getByRole("button", { name: "Verified sender" }),
        ).toHaveAttribute("aria-pressed", "true");
        fireEvent.click(
            screen.getByRole("button", { name: "View raw message" }),
        );

        expect(onRaw).toHaveBeenCalledWith(checked);
    });

    it("warns of a sender that failed the checks", () => {
        renderConversation({
            conversation: view(
                message({
                    checks: { spf: "pass", dkim: "fail", dmarc: "fail" },
                }),
            ),
        });

        expect(
            screen.getByRole("button", { name: "Not verified" }),
        ).toBeInTheDocument();
        expect(screen.getByRole("note")).toHaveTextContent(
            "This may not be who it says. The sender failed the DKIM and DMARC checks.",
        );
    });

    it("doesn't verify a sender that wasn't checked, nor warn of them", () => {
        renderConversation({ conversation: view(message({ checks: null })) });

        expect(
            screen.getByRole("button", { name: "Not verified" }),
        ).toBeInTheDocument();
        expect(screen.queryByRole("note")).not.toBeInTheDocument();
    });

    it("tells nothing of the sender of a conversation of the user's own", () => {
        renderConversation({ conversation: view(message({ from: NORA })) });

        expect(
            screen.queryByRole("button", { name: /verified/i }),
        ).not.toBeInTheDocument();
        expect(screen.getByText("You")).toBeInTheDocument();
    });

    it("says who else an email went to, the user first", () => {
        renderConversation({
            conversation: view(
                message({
                    to: [NORA],
                    cc: [
                        {
                            name: "Sofia Marchetti",
                            address: "sofia@marchetti.example",
                        },
                        { name: "", address: "ravi@menon.example" },
                    ],
                }),
            ),
        });

        expect(
            screen.getByText("to you, Sofia Marchetti and ravi@menon.example"),
        ).toBeInTheDocument();
    });

    it("says nothing of who an email went to when it was the user alone", () => {
        renderConversation();

        expect(screen.queryByText(/^to /)).not.toBeInTheDocument();
    });

    it("names a sender by address when it has no name", () => {
        renderConversation({
            conversation: view(
                message({ from: { name: "", address: "builds@ci.example" } }),
            ),
        });

        expect(screen.getByText("builds@ci.example")).toBeInTheDocument();
    });

    it("offers the older emails of a long conversation, and brings them when asked", () => {
        const onEarlier = vi.fn();
        renderConversation({
            conversation: { ...view(message()), earlier: 12 },
            onEarlier,
        });

        fireEvent.click(
            screen.getByRole("button", { name: "12 earlier emails" }),
        );

        expect(onEarlier).toHaveBeenCalledTimes(1);
    });

    it("offers no older emails when there are none, or no way to bring them", () => {
        const { rerender } = renderConversation({ onEarlier: vi.fn() });

        expect(screen.queryByRole("button", { name: /earlier/ })).toBeNull();

        rerender(
            <Conversation
                conversation={{ ...view(message()), earlier: 1 }}
                me={ME}
                now={NOW}
                info={false}
                onInfo={vi.fn()}
                onRaw={vi.fn()}
                onPreview={vi.fn()}
            />,
        );

        expect(screen.queryByRole("button", { name: /earlier/ })).toBeNull();
    });

    it("shows the time of each email", () => {
        renderConversation({
            conversation: view(message({ date: NOW - 26 * 60 * 60 * 1000 })),
        });

        expect(screen.getByText("Yesterday, 10:00")).toBeInTheDocument();
    });

    it("shows an email in HTML in a frame that runs no script", () => {
        const { container } = renderConversation({
            conversation: view(message({ id: "html", html: true })),
        });

        const frame = container.querySelector("iframe")!;
        expect(frame).toHaveAttribute("src", "/api/messages/html/html");
        expect(frame).toHaveAttribute(
            "sandbox",
            "allow-same-origin allow-popups allow-popups-to-escape-sandbox",
        );
        expect(frame).toHaveAttribute("title", "Menu for Saturday");
        expect(
            screen.queryByText("Perfect. Then this is the plan."),
        ).toBeNull();
    });

    it("fits the frame to its email, as it loads and as the window changes", () => {
        const { container, unmount } = renderConversation({
            conversation: view(
                message({ id: "html", html: true, subject: "" }),
            ),
        });
        const frame = container.querySelector("iframe")!;
        expect(frame).toHaveAttribute("title", "(no subject)");
        const page = { documentElement: { scrollHeight: 420 } };
        Object.defineProperty(frame, "contentDocument", { value: page });

        fireEvent.load(frame);
        expect(frame.style.height).toBe("420px");

        page.documentElement.scrollHeight = 380;
        fireEvent(window, new Event("resize"));
        expect(frame.style.height).toBe("380px");

        unmount();
        expect(() => fireEvent(window, new Event("resize"))).not.toThrow();
    });

    it("holds back pictures from other sites until asked for", () => {
        const { container } = renderConversation({
            conversation: view(
                message({ id: "html", html: true, remote: true }),
            ),
        });

        expect(screen.getByRole("note")).toHaveTextContent(
            "Pictures from other sites are hidden.",
        );
        fireEvent.click(screen.getByRole("button", { name: "Show pictures" }));

        expect(container.querySelector("iframe")).toHaveAttribute(
            "src",
            "/api/messages/html/html?pictures=true",
        );
        expect(screen.queryByRole("note")).not.toBeInTheDocument();
    });

    it("lists the files, opening PDFs, downloading others and showing pictures", () => {
        const { onPreview } = renderConversation({
            conversation: view(
                message({
                    id: "files",
                    attachments: [
                        {
                            index: 0,
                            name: "menu.pdf",
                            content_type: "application/pdf",
                            size: 312 * 1024,
                            image: false,
                        },
                        {
                            index: 1,
                            name: "notes.txt",
                            content_type: "text/plain",
                            size: 400,
                            image: false,
                        },
                        {
                            index: 2,
                            name: "fish.png",
                            content_type: "image/png",
                            size: 2 * 1024 * 1024,
                            image: true,
                        },
                    ],
                }),
            ),
        });

        const pdf = screen.getByRole("link", { name: /menu.pdf/ });
        expect(pdf).toHaveAttribute("href", "/api/messages/files/files/0");
        expect(pdf).toHaveAttribute("target", "_blank");
        expect(pdf).toHaveTextContent("312 KB");
        const text = screen.getByRole("link", { name: /notes.txt/ });
        expect(text).toHaveAttribute(
            "href",
            "/api/messages/files/files/1?download=true",
        );
        expect(text).toHaveTextContent("400 B");

        fireEvent.click(screen.getByRole("button", { name: "fish.png" }));

        expect(onPreview).toHaveBeenCalledWith(
            expect.objectContaining({ id: "files" }),
            expect.objectContaining({ name: "fish.png" }),
        );
    });

    it("shows what comes under the last message", () => {
        renderConversation({ after: <p>Reply box</p> });

        expect(screen.getByText("Reply box")).toBeInTheDocument();
    });

    it.each([
        ["sending", "Sending"],
        ["delivered", "Delivered"],
    ] as const)(
        "says where an email the user sent stands: %s",
        (state, label) => {
            const { onInfo } = renderConversation({
                conversation: view(message(), sent(delivery({ state }))),
            });

            fireEvent.click(screen.getByRole("button", { name: label }));

            expect(onInfo).toHaveBeenCalledOnce();
            expect(
                screen.queryByRole("button", { name: "Verified sender" }),
            ).toBeNull();
            expect(screen.queryByRole("note")).toBeNull();
        },
    );

    it("tells why an email the user sent is tried again, and when", () => {
        renderConversation({
            conversation: view(
                sent(
                    delivery({ recipient: "a@b" }),
                    delivery({
                        state: "retrying",
                        reason: "The other server is busy",
                        next_try: NOW + 60 * 60 * 1000,
                        give_up: new Date(2026, 11, 23).getTime(),
                    }),
                ),
            ),
        });

        expect(
            screen.getByRole("button", { name: "Trying again" }),
        ).toBeInTheDocument();
        expect(
            screen.getByText(
                "The other server is busy. Next try in 1 hour, until 23 December.",
            ),
        ).toBeInTheDocument();
    });

    it("tells why an email the user sent wasn't delivered, to edit and send it again", () => {
        const onEditAgain = vi.fn();
        renderConversation({
            conversation: view(
                sent(delivery({ state: "failed", reason: "No such user" })),
            ),
            onEditAgain,
        });

        expect(
            screen.getByRole("button", { name: "Not delivered" }),
        ).toBeInTheDocument();
        expect(screen.getByText("No such user")).toBeInTheDocument();

        fireEvent.click(
            screen.getByRole("button", { name: "Edit and send again" }),
        );

        expect(onEditAgain).toHaveBeenCalledWith(
            expect.objectContaining({ id: "sent" }),
        );
    });

    it("tells why an email wasn't delivered without a way to send it again", () => {
        renderConversation({
            conversation: view(
                sent(delivery({ state: "failed", reason: "No such user" })),
            ),
        });

        expect(screen.getByText("No such user")).toBeInTheDocument();
        expect(
            screen.queryByRole("button", { name: "Edit and send again" }),
        ).toBeNull();
    });

    it("shows how an email the user sent was handled, and its raw message", () => {
        const { onRaw } = renderConversation({
            conversation: view(message(), sent(delivery())),
            info: true,
        });

        expect(screen.getByText("How it was sent")).toBeInTheDocument();
        expect(screen.queryByText("How it got here")).toBeNull();

        fireEvent.click(
            screen.getByRole("button", { name: "View raw message" }),
        );

        expect(onRaw).toHaveBeenCalledWith(
            expect.objectContaining({ id: "sent" }),
        );
    });

    it("tells of the sender when the user's own email has no deliveries", () => {
        renderConversation({
            conversation: view(message(), message({ id: "own", from: NORA })),
        });

        expect(
            screen.getByRole("button", { name: "Verified sender" }),
        ).toBeInTheDocument();
    });

    it("shows a reply just sent at once, until the conversation has it", () => {
        const pending = [
            { id: "pending-1", body: "Fish for all.\n\nSee you!", date: NOW },
        ];
        const { rerender } = renderConversation({ pending });

        expect(screen.getByText("Just now")).toBeInTheDocument();
        expect(screen.getByText("Fish for all.")).toBeInTheDocument();
        expect(screen.getByText("See you!")).toBeInTheDocument();

        rerender(
            <Conversation
                conversation={view(
                    message(),
                    message({ id: "pending-1", from: NORA }),
                )}
                me={ME}
                now={NOW}
                info={false}
                onInfo={() => {}}
                onRaw={() => {}}
                onPreview={() => {}}
                pending={pending}
            />,
        );

        expect(screen.queryByText("Just now")).toBeNull();
    });

    it("tells of the person whose name or avatar is pointed at or pressed", () => {
        const onPerson = vi.fn();
        const onPersonLeave = vi.fn();
        renderConversation({
            conversation: view(message(), message({ id: "own", from: NORA })),
            onPerson,
            onPersonLeave,
        });
        const name = screen.getByRole("button", { name: "Tomás Reis" });
        const tomas = {
            name: "Tomás Reis",
            address: "tomas@northpier.example",
        };

        fireEvent.pointerEnter(name, { pointerType: "touch" });
        expect(onPerson).not.toHaveBeenCalled();

        fireEvent.pointerEnter(name, { pointerType: "mouse" });
        fireEvent.pointerLeave(name);
        fireEvent.click(
            screen.getByRole("button", { name: "About Tomás Reis" }),
        );
        fireEvent.click(screen.getByRole("button", { name: "You" }));

        expect(onPerson.mock.calls).toEqual([
            [tomas, name.closest("header"), false],
            [
                tomas,
                screen.getByRole("button", { name: "About Tomás Reis" }),
                true,
            ],
            [
                ME,
                screen.getByRole("button", { name: "You" }).closest("header"),
                true,
            ],
        ]);
        expect(onPersonLeave).toHaveBeenCalledOnce();
    });

    it("leaves names and avatars as text when nobody listens", () => {
        renderConversation();

        expect(screen.queryByRole("button", { name: "Tomás Reis" })).toBeNull();
        expect(screen.getByText("Tomás Reis")).toBeInTheDocument();
    });

    it("leaves the pointer leaving a name to nobody when nobody listens for it", () => {
        const onPerson = vi.fn();
        renderConversation({ onPerson });

        expect(() =>
            fireEvent.pointerLeave(
                screen.getByRole("button", { name: "Tomás Reis" }),
            ),
        ).not.toThrow();
    });
});
