import type { Meta, StoryObj } from "@storybook/react-vite";
import { Header } from "./Header";

const meta = {
    component: Header,
    parameters: { layout: "fullscreen" },
    args: {
        view: "split",
        sided: true,
        narrow: false,
        query: "",
        folder: "inbox",
        counts: { folders: { inbox: 3 }, kinds: { people: 2, receipts: 1 } },
        dark: false,
        onSidebar: () => {},
        onView: () => {},
        onSearch: () => {},
        onClearSearch: () => {},
        onFolder: () => {},
        onKind: () => {},
        onTheme: () => {},
        onSignOut: () => {},
        onCommands: () => {},
        onCompose: () => {},
    },
} satisfies Meta<typeof Header>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Searching: Story = {
    args: { query: "saturday" },
};

/**
 * Without the sidebar: the folders behind the balloon, the types as tabs,
 * Search and Compose.
 */
export const Unsided: Story = {
    args: { sided: false },
};

/**
 * Without the sidebar, showing a search.
 */
export const UnsidedSearching: Story = {
    args: { sided: false, query: "saturday" },
};
