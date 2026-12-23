import { fireEvent, render, screen } from "@testing-library/react";
import { createRef } from "react";
import type { ComponentProps } from "react";
import { describe, expect, it, vi } from "vitest";
import { Header } from "./Header";

const header = (props: Partial<ComponentProps<typeof Header>> = {}) => {
    const handlers = {
        onSidebar: vi.fn(),
        onView: vi.fn(),
        onSearch: vi.fn(),
        onClearSearch: vi.fn(),
        onFolder: vi.fn(),
        onKind: vi.fn(),
        onTheme: vi.fn(),
        onSignOut: vi.fn(),
        onCommands: vi.fn(),
        onCompose: vi.fn(),
    };
    render(
        <Header
            view="split"
            sided
            narrow={false}
            query=""
            folder="inbox"
            counts={{ folders: { inbox: 3 }, kinds: { people: 2 } }}
            dark={false}
            {...handlers}
            {...props}
        />,
    );
    return handlers;
};

describe("Header", () => {
    it("is the banner with the logo, the search and the view switch", () => {
        header();

        expect(screen.getByRole("banner")).toBeInTheDocument();
        expect(
            screen.getByRole("img", { name: "Mailsis" }),
        ).toBeInTheDocument();
        expect(
            screen.getByRole("searchbox", { name: "Search mail" }),
        ).toBeInTheDocument();
        expect(screen.getByRole("group", { name: "View" })).toBeInTheDocument();
    });

    it("hides and shows the sidebar, saying which with its key", () => {
        const { onSidebar } = header();

        const toggle = screen.getByRole("button", { name: "Hide the sidebar" });
        expect(toggle.parentElement).toHaveAttribute(
            "title",
            "Hide the sidebar, key B",
        );
        fireEvent.click(toggle);

        expect(onSidebar).toHaveBeenCalledTimes(1);
    });

    it("offers to show the sidebar when it is hidden", () => {
        header({ sided: false });

        expect(
            screen.getByRole("button", { name: "Show the sidebar" }),
        ).toBeInTheDocument();
    });

    it.each([
        ["in Focus", { view: "focus" as const }],
        ["on phones", { narrow: true }],
    ])("has no sidebar to show %s", (_, props) => {
        header(props);

        expect(
            screen.queryByRole("button", { name: /the sidebar/ }),
        ).not.toBeInTheDocument();
    });

    it("searches as the user types, and clears with Esc", () => {
        const { onSearch, onClearSearch } = header({ query: "sea" });
        const field = screen.getByRole("searchbox");

        expect(field).toHaveValue("sea");
        fireEvent.change(field, { target: { value: "sea bass" } });
        fireEvent.keyDown(field, { key: "Escape" });

        expect(onSearch).toHaveBeenCalledWith("sea bass");
        expect(onClearSearch).toHaveBeenCalledTimes(1);
    });

    it("hands out its search field", () => {
        const searchRef = createRef<HTMLInputElement>();
        header({ searchRef });

        expect(searchRef.current).toBe(screen.getByRole("searchbox"));
    });

    it("switches the view", () => {
        const { onView } = header();

        fireEvent.click(screen.getByRole("button", { name: "Focus" }));

        expect(onView).toHaveBeenCalledWith("focus");
    });

    it("without the sidebar, holds the folders, the types, Search and Compose", () => {
        const { onCommands, onCompose, onKind } = header({ sided: false });

        expect(
            screen.getByRole("button", { name: "Folders, now in Inbox" }),
        ).toBeInTheDocument();
        expect(screen.queryByRole("searchbox")).toBeNull();
        expect(
            screen.getByRole("navigation", { name: "Types" }),
        ).toHaveTextContent("All3People2ReceiptsAlertsReading");

        fireEvent.click(
            screen.getByRole("button", { name: "Search and commands" }),
        );
        fireEvent.click(screen.getByRole("button", { name: "Compose" }));
        fireEvent.click(screen.getByRole("button", { name: /^People/ }));

        expect(onCommands).toHaveBeenCalledOnce();
        expect(onCompose).toHaveBeenCalledOnce();
        expect(onKind).toHaveBeenCalledWith("people");
        expect(
            screen.getByRole("button", { name: "Search and commands" }),
        ).toHaveTextContent("SearchCtrl K");
    });

    it("chooses no folder of its menu while a type or a search shows", () => {
        header({ sided: false, kind: "people" });

        fireEvent.click(
            screen.getByRole("button", { name: "Folders, now in Inbox" }),
        );

        expect(
            screen.getByRole("button", { name: /^Inbox/ }),
        ).not.toHaveAttribute("aria-current");
    });

    it("keeps only the icon of Compose on phones", () => {
        header({ sided: false, narrow: true });

        expect(
            screen.getByRole("button", { name: "Compose" }),
        ).not.toHaveTextContent("Compose");
    });
});
