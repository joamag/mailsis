import { render, screen } from "@testing-library/react";
import type { ComponentProps } from "react";
import { describe, expect, it } from "vitest";
import { MailTemplate } from "./MailTemplate";
import styles from "./MailTemplate.module.css";

const props = (
    overrides: Partial<ComponentProps<typeof MailTemplate>> = {},
): ComponentProps<typeof MailTemplate> => ({
    view: "split",
    sided: true,
    reading: false,
    header: <header>Header</header>,
    sidebar: <nav aria-label="Folders">Sidebar</nav>,
    list: <p>Rows</p>,
    toolbar: <div role="toolbar">Toolbar</div>,
    mail: <p>Email</p>,
    mailKey: "a",
    listLabel: "Emails",
    readingLabel: "Open email",
    ...overrides,
});

/**
 * The list and the open email, found by their labels as either may be hidden.
 */
const list = () => document.querySelector('section[aria-label="Emails"]');
const read = () => document.querySelector('article[aria-label="Open email"]');

describe("MailTemplate", () => {
    it("lays out the header, the sidebar, the list and the open email", () => {
        const { container } = render(<MailTemplate {...props()} />);

        expect(screen.getByRole("banner")).toHaveTextContent("Header");
        expect(
            screen.getByRole("navigation", { name: "Folders" }),
        ).toBeInTheDocument();
        expect(screen.getByRole("main")).toBeInTheDocument();
        expect(list()).toHaveTextContent("Rows");
        expect(read()).toHaveTextContent("ToolbarEmail");
        const app = container.firstChild as HTMLElement;
        expect(app).toHaveAttribute("data-view", "split");
        expect(app).toHaveClass(styles.split, styles.sided);
    });

    it("leaves the sidebar out when it is hidden", () => {
        const { container } = render(
            <MailTemplate {...props({ sided: false })} />,
        );

        expect(screen.queryByRole("navigation")).not.toBeInTheDocument();
        expect(container.firstChild).not.toHaveClass(styles.sided);
    });

    it("shows the list and the open email side by side in Split", () => {
        render(<MailTemplate {...props({ reading: true })} />);

        expect(list()).toBeVisible();
        expect(read()).toBeVisible();
    });

    it.each(["list", "focus"] as const)(
        "shows the list alone in %s, until a conversation opens over it",
        (view) => {
            const { rerender, container } = render(
                <MailTemplate {...props({ view })} />,
            );

            expect(list()).toBeVisible();
            expect(read()).not.toBeVisible();

            rerender(<MailTemplate {...props({ view, reading: true })} />);

            expect(list()).not.toBeVisible();
            expect(read()).toBeVisible();
            expect(container.firstChild).toHaveClass(styles.reading);
        },
    );

    it("starts another conversation at the top, and keeps the place of the same one", () => {
        const { container, rerender } = render(<MailTemplate {...props()} />);
        const scroller = container.querySelector(`.${styles.mail}`)!;

        scroller.scrollTop = 300;
        rerender(<MailTemplate {...props({ view: "focus" })} />);
        expect(scroller.scrollTop).toBe(300);

        rerender(<MailTemplate {...props({ mailKey: "b" })} />);
        expect(scroller.scrollTop).toBe(0);
    });

    it("lays the toast and what opens over the app on top", () => {
        render(
            <MailTemplate
                {...props({
                    toast: <div role="status">Archived</div>,
                    overlays: <div role="dialog" aria-label="Raw message" />,
                })}
            />,
        );

        expect(screen.getByRole("status")).toHaveTextContent("Archived");
        expect(
            screen.getByRole("dialog", { name: "Raw message" }),
        ).toBeInTheDocument();
    });

    it("marks the open email, which grows out of its row as it opens", () => {
        render(<MailTemplate {...props({ reading: true })} />);

        expect(
            screen.getByRole("article", { name: "Open email" }),
        ).toHaveAttribute("data-motion", "read");
    });
});
