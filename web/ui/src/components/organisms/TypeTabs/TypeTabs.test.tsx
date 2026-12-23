import { fireEvent, render, screen } from "@testing-library/react";
import type { ComponentProps } from "react";
import { describe, expect, it, vi } from "vitest";
import { TypeTabs } from "./TypeTabs";

const tabs = (props: Partial<ComponentProps<typeof TypeTabs>> = {}) => {
    const handlers = { onKind: vi.fn(), onClearSearch: vi.fn() };
    render(
        <TypeTabs
            folder="inbox"
            query=""
            counts={{ folders: { inbox: 1200 }, kinds: { alerts: 2 } }}
            {...handlers}
            {...props}
        />,
    );
    return handlers;
};

const nav = () => screen.getByRole("navigation", { name: "Types" });

describe("TypeTabs", () => {
    it("shows the types of the inbox with their unread counts, All chosen", () => {
        tabs();

        expect(nav()).toHaveTextContent("All1,200PeopleReceiptsAlerts2Reading");
        expect(screen.getByRole("button", { name: /^All/ })).toHaveAttribute(
            "aria-current",
            "true",
        );
        expect(screen.getByLabelText("2 unread")).toHaveTextContent("2");
    });

    it("marks the type shown, and goes to a type or to All", () => {
        const { onKind } = tabs({ kind: "alerts" });

        expect(screen.getByRole("button", { name: /^Alerts/ })).toHaveAttribute(
            "aria-current",
            "true",
        );
        expect(
            screen.getByRole("button", { name: /^All/ }),
        ).not.toHaveAttribute("aria-current");

        fireEvent.click(screen.getByRole("button", { name: "People" }));
        fireEvent.click(screen.getByRole("button", { name: /^All/ }));

        expect(onKind.mock.calls).toEqual([["people"], [undefined]]);
    });

    it("shows nothing in the other folders", () => {
        tabs({ folder: "sent" });

        expect(nav()).toBeEmptyDOMElement();
    });

    it("shows what is searched instead, with a way to clear it", () => {
        const { onClearSearch } = tabs({ query: "saturday", folder: "sent" });

        expect(nav()).toHaveTextContent('Emails with "saturday"');
        expect(screen.queryByRole("button", { name: /^All/ })).toBeNull();

        fireEvent.click(screen.getByRole("button", { name: "Clear search" }));

        expect(onClearSearch).toHaveBeenCalledOnce();
    });
});
