import type { Meta, StoryObj } from "@storybook/react-vite";
import { Logo } from "./Logo";

const meta = {
    component: Logo,
} satisfies Meta<typeof Logo>;

export default meta;

type Story = StoryObj<typeof meta>;

/**
 * As the header shows it.
 */
export const Default: Story = {};

/**
 * As the sign-in screen shows it.
 */
export const Large: Story = {
    args: { size: 36 },
};
