import type { Meta, StoryObj } from "@storybook/react-vite";
import { IconButton } from "./IconButton";

const meta = {
    component: IconButton,
    args: {
        icon: "archive",
        label: "Archive",
    },
} satisfies Meta<typeof IconButton>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

/**
 * A star that is on.
 */
export const Pressed: Story = {
    args: {
        icon: "star",
        label: "Star",
        pressed: true,
    },
};
