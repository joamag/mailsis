import type { Meta, StoryObj } from "@storybook/react-vite";
import { TypeTabs } from "./TypeTabs";

const meta = {
    component: TypeTabs,
    args: {
        folder: "inbox",
        query: "",
        counts: { folders: { inbox: 4 }, kinds: { people: 3, alerts: 1 } },
        onKind: () => {},
        onClearSearch: () => {},
    },
} satisfies Meta<typeof TypeTabs>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Searching: Story = {
    args: { query: "saturday" },
};
