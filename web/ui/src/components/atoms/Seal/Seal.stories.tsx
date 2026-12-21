import type { Meta, StoryObj } from "@storybook/react-vite";
import { Seal } from "./Seal";

const meta = {
    component: Seal,
    args: { name: "DKIM", passed: true, result: "passed" },
} satisfies Meta<typeof Seal>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Passed: Story = {};

export const Failed: Story = {
    args: { passed: false, result: "failed" },
};
