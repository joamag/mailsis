import type { Meta, StoryObj } from "@storybook/react-vite";
import { Notice } from "./Notice";

const meta = {
    component: Notice,
    args: {
        text: "This may not be who it says. The sender failed the DKIM and DMARC checks.",
    },
} satisfies Meta<typeof Notice>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Bad: Story = {};

export const Waiting: Story = {
    args: {
        text: "The other server didn't answer. Next try in 15 minutes.",
        tone: "wait",
    },
};
