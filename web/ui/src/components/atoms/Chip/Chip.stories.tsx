import type { Meta, StoryObj } from "@storybook/react-vite";
import { Chip } from "./Chip";

const meta = {
    component: Chip,
    args: { label: "Sending" },
} satisfies Meta<typeof Chip>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Sending: Story = {};

export const Retrying: Story = {
    args: { label: "Trying again", tone: "wait" },
};

export const Failed: Story = {
    args: { label: "Not delivered", tone: "bad" },
};
