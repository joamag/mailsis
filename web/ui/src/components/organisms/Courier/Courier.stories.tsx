import type { Meta, StoryObj } from "@storybook/react-vite";
import { Courier } from "./Courier";

const meta = {
    component: Courier,
    args: { from: { left: 600, width: 520 }, onDone: () => {} },
} satisfies Meta<typeof Courier>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};
