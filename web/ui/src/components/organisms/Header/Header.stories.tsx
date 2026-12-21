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
        onSidebar: () => {},
        onView: () => {},
        onSearch: () => {},
        onClearSearch: () => {},
    },
} satisfies Meta<typeof Header>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Searching: Story = {
    args: { query: "saturday" },
};
