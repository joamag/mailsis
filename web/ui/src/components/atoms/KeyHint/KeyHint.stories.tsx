import type { Meta, StoryObj } from "@storybook/react-vite";
import { KeyHint } from "./KeyHint";

const meta = {
    component: KeyHint,
    args: { keys: "R" },
} satisfies Meta<typeof KeyHint>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Combination: Story = {
    args: { keys: "Ctrl K" },
};
