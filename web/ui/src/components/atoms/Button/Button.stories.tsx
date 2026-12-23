import type { Meta, StoryObj } from "@storybook/react-vite";
import { Button } from "./Button";

const meta = {
    component: Button,
    args: {
        label: "Sign in",
    },
} satisfies Meta<typeof Button>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

/**
 * With an icon after its text, as Send.
 */
export const WithIcon: Story = {
    args: {
        label: "Send",
        icon: "send",
    },
};

/**
 * The icon alone, in a narrow window.
 */
export const Compact: Story = {
    args: {
        label: "Compose",
        icon: "compose",
        compact: true,
    },
};
