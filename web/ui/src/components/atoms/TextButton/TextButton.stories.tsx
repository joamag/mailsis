import type { Meta, StoryObj } from "@storybook/react-vite";
import { TextButton } from "./TextButton";

const meta = {
    component: TextButton,
    args: {
        label: "View raw message",
    },
} satisfies Meta<typeof TextButton>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const WithIcon: Story = {
    args: {
        label: "Reply all",
        icon: "replyAll",
    },
};
