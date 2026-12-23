import { act, fireEvent, render, screen } from "@testing-library/react";
import type { ComponentProps } from "react";
import { describe, expect, it, vi } from "vitest";
import type { Conversation } from "../../../api/types";
import { NOW, conversation } from "../../../test/mail";
import { INTRO_TIME, MessageList, heightOf, whoOf } from "./MessageList";
import styles from "./MessageList.module.css";

/**
 * As many conversations as told, t0, t1 and so on.
 */
const many = (count: number) =>
    Array.from({ length: count }, (_, index) => conversation(`t${index}`));

const list = (props: Partial<ComponentProps<typeof MessageList>> = {}) => {
    const onAction = vi.fn();
    const onNeed = vi.fn();
    const result = render(
        <MessageList
            rows={many(3)}
            ready
            layout="list"
            narrow={false}
            star={false}
            selected={null}
            fresh={[]}
            me="nora@example.com"
            now={NOW}
            empty="Nothing here"
            label="Emails"
            onAction={onAction}
            onNeed={onNeed}
            {...props}
        />,
    );
    return {
        ...result,
        onAction,
        onNeed,
        scroller: screen.getByRole("region", { name: "Emails" }),
    };
};

const drawn = () =>
    screen
        .queryAllByRole("button", { name: /^Open/ })
        .map((button) => button.getAttribute("aria-label")?.split(",")[0]);

describe("heightOf", () => {
    it("gives the height of a row in each layout, and on phones", () => {
        expect(heightOf("list", false)).toBe(44);
        expect(heightOf("split", false)).toBe(60);
        expect(heightOf("focus", false)).toBe(56);
        expect(heightOf("split", true)).toBe(58);
    });
});

describe("whoOf", () => {
    it("names who wrote the newest email, by name or else by address", () => {
        expect(whoOf(conversation("a"), "nora@example.com")).toBe("Tomás Reis");
        expect(
            whoOf(
                conversation(
                    "a",
                    {},
                    { from: { name: "", address: "builds@ci.example" } },
                ),
                "nora@example.com",
            ),
        ).toBe("builds@ci.example");
    });

    it("names who the user's own email went to", () => {
        const own = {
            from: { name: "Nora Vale", address: "nora@example.com" },
        };

        expect(
            whoOf(
                conversation(
                    "a",
                    {},
                    {
                        ...own,
                        to: [
                            {
                                name: "Ravi Menon",
                                address: "ravi@menon.example",
                            },
                        ],
                    },
                ),
                "nora@example.com",
            ),
        ).toBe("Ravi Menon");
        expect(
            whoOf(
                conversation(
                    "a",
                    {},
                    {
                        ...own,
                        to: [{ name: "", address: "pedro@oldmill.example" }],
                    },
                ),
                "nora@example.com",
            ),
        ).toBe("pedro@oldmill.example");
        expect(
            whoOf(
                conversation("a", {}, { ...own, to: [] }),
                "nora@example.com",
            ),
        ).toBe("Nora Vale");
    });
});

describe("MessageList", () => {
    it("is a region of rows, each opening its conversation", () => {
        const { onAction } = list();

        expect(drawn()).toEqual([
            "Open Menu for Saturday",
            "Open Menu for Saturday",
            "Open Menu for Saturday",
        ]);
        fireEvent.click(screen.getAllByRole("button", { name: /^Open/ })[1]);
        expect(onAction).toHaveBeenCalledWith("t1", "open");
    });

    it("hands the actions of a row on, with its thread", () => {
        const { onAction } = list({
            rows: [conversation("a", { unread: true })],
            star: true,
        });

        fireEvent.click(screen.getByRole("button", { name: "Star" }));
        fireEvent.click(screen.getByRole("button", { name: "Archive" }));
        fireEvent.click(screen.getByRole("button", { name: "Read later" }));
        fireEvent.click(screen.getByRole("button", { name: "Mark as read" }));

        expect(onAction.mock.calls).toEqual([
            ["a", "star"],
            ["a", "archive"],
            ["a", "later"],
            ["a", "read"],
        ]);
    });

    it("names a row without a subject, and offers to mark a read one as unread", () => {
        list({ rows: [conversation("a", {}, { subject: "" })] });

        expect(
            screen.getByRole("button", {
                name: "Open (no subject), from Tomás Reis",
            }),
        ).toBeInTheDocument();
        expect(
            screen.getByRole("button", { name: "Mark as unread" }),
        ).toBeInTheDocument();
    });

    it("draws only the rows in view, and more as it scrolls", () => {
        const { scroller } = list({ rows: many(1000) });

        expect(drawn()).toHaveLength(28);

        scroller.scrollTop = 2000;
        fireEvent.scroll(scroller);

        const shown = screen
            .getAllByRole("button", { name: /^Open/ })
            .map((button) =>
                button.closest(`.${styles.place}`)?.getAttribute("style"),
            );
        expect(shown).toHaveLength(36);
        expect(shown[0]).toContain(`translateY(${6 + 37 * 44}px)`);
    });

    it("makes room for every row, drawn or not", () => {
        const { container } = list({ rows: many(1000) });

        expect(container.querySelector(`.${styles.track}`)).toHaveStyle({
            height: `${6 + 1000 * 44 + 90}px`,
        });
    });

    it("asks for the rows in view that haven't come", () => {
        const rows: (Conversation | undefined)[] = many(100).map(
            (row, index) => (index < 10 ? row : undefined),
        );
        const { onNeed } = list({ rows });

        expect(onNeed).toHaveBeenCalledWith(0, 27);
        expect(drawn()).toHaveLength(10);
    });

    it("asks for the rows in view that haven't come", () => {
        const rows = Array.from({ length: 50 }, (_, index) =>
            index < 5 ? conversation(`t${index}`) : undefined,
        );
        const { onNeed } = list({ rows });

        expect(onNeed).toHaveBeenCalledWith(0, expect.any(Number));
    });

    it("tells the rows in view even once they came, as they may have changed, and none without rows", () => {
        const { onNeed, scroller, unmount } = list({ rows: many(100) });
        expect(onNeed).toHaveBeenCalledWith(0, 27);

        fireEvent.scroll(scroller, { target: { scrollTop: 50 * 44 } });
        expect(onNeed).toHaveBeenLastCalledWith(41, 77);

        unmount();
        expect(list({ rows: [] }).onNeed).not.toHaveBeenCalled();
    });

    it("moves one highlight to the chosen row", () => {
        const { container, rerender } = list({ rows: many(5), selected: "t2" });
        const highlight = () => container.querySelector(`.${styles.highlight}`);

        expect(highlight()).toHaveStyle({
            transform: `translateY(${6 + 2 * 44}px)`,
            height: "44px",
        });

        rerender(
            <MessageList
                rows={many(5)}
                ready
                layout="focus"
                narrow={false}
                star={false}
                selected="t3"
                fresh={[]}
                me="nora@example.com"
                now={NOW}
                empty="Nothing here"
                label="Emails"
                onAction={() => {}}
                onNeed={() => {}}
            />,
        );

        expect(highlight()).toHaveStyle({
            transform: `translateY(${26 + 3 * 56}px)`,
            height: "56px",
        });
    });

    it("has no highlight when no row of the list is chosen", () => {
        const { container } = list({ selected: "elsewhere" });

        expect(container.querySelector(`.${styles.highlight}`)).toBeNull();
    });

    it("keeps the chosen row in view as it moves", () => {
        const { scroller, rerender } = list({ rows: many(100) });
        const props = {
            rows: many(100),
            ready: true,
            layout: "list" as const,
            narrow: false,
            star: false,
            fresh: [],
            me: "nora@example.com",
            now: NOW,
            empty: "Nothing here",
            label: "Emails",
            onAction: () => {},
            onNeed: () => {},
        };

        rerender(<MessageList {...props} selected="t50" />);

        expect(scroller.scrollTop).toBe(6 + 50 * 44 + 44 + 8);

        rerender(<MessageList {...props} selected="t2" />);

        expect(scroller.scrollTop).toBe(2 * 44);
    });

    it("marks the rows that just came", () => {
        list({ fresh: ["t1"] });

        expect(
            screen.getAllByRole("button", { name: /^Open/ })[1].parentElement
                ?.className,
        ).toMatch(/fresh/);
    });

    it("says there is nothing in a word, in Split", () => {
        list({ rows: [] });

        expect(screen.getByText("Nothing here").tagName).toBe("P");
    });

    it("shows what it is given when there is nothing", () => {
        list({ rows: [], empty: <h3>All clear</h3> });

        expect(
            screen.getByRole("heading", { name: "All clear" }),
        ).toBeInTheDocument();
    });

    it("says nothing until the first page has come", () => {
        list({ rows: [], ready: false });

        expect(screen.queryByText("Nothing here")).not.toBeInTheDocument();
    });

    it("follows the size of the window, and stops once it is gone", () => {
        const observed: Element[] = [];
        const disconnect = vi.fn();
        let resize = () => {};
        vi.stubGlobal(
            "ResizeObserver",
            class {
                constructor(callback: () => void) {
                    resize = callback;
                }
                observe(element: Element) {
                    observed.push(element);
                }
                disconnect = disconnect;
            },
        );
        const { scroller, unmount } = list({ rows: many(1000) });
        expect(observed).toEqual([scroller]);

        scroller.scrollTop = 4400;
        act(() => resize());

        expect(drawn()[0]).toBeDefined();
        unmount();
        expect(disconnect).toHaveBeenCalledTimes(1);
    });

    it.each([
        ["sending", "Sending"],
        ["retrying", "Trying again"],
        ["failed", "Not delivered"],
    ] as const)(
        "says where a sent email stands while it isn't delivered: %s",
        (delivery, label) => {
            list({
                rows: [
                    conversation("a", { delivery }),
                    conversation("b", { delivery: "delivered" }),
                    conversation("c", { delivery: null }),
                ],
            });

            expect(screen.getAllByText(label)).toHaveLength(1);
            expect(screen.queryByText("Delivered")).toBeNull();
        },
    );

    it("brings in the first rows one after the other, once", () => {
        vi.useFakeTimers();
        const { rerender, container } = list({ rows: [], ready: false });
        const track = () => container.querySelector(`.${styles.track}`);

        rerender(
            <MessageList
                rows={many(3)}
                ready
                layout="list"
                narrow={false}
                star={false}
                selected={null}
                fresh={[]}
                me="nora@example.com"
                now={NOW}
                empty="Nothing here"
                label="Emails"
                onAction={() => {}}
                onNeed={() => {}}
            />,
        );
        expect(track()).toHaveClass(styles.intro);

        act(() => vi.advanceTimersByTime(INTRO_TIME));
        expect(track()).not.toHaveClass(styles.intro);
    });

    it("doesn't bring in the rows of a list that was there already", () => {
        const { container } = list();

        expect(container.querySelector(`.${styles.intro}`)).toBeNull();
    });

    it("marks the list, its rows and its highlight for the motion of the screen", () => {
        const { scroller, container } = list({ selected: "t1" });

        expect(scroller).toHaveAttribute("data-motion", "list");
        expect(
            container.querySelector("[data-motion=cur]"),
        ).toBeInTheDocument();
        expect(
            [...container.querySelectorAll("[data-row]")].map((row) =>
                row.getAttribute("data-row"),
            ),
        ).toEqual(["t0", "t1", "t2"]);
    });
});
