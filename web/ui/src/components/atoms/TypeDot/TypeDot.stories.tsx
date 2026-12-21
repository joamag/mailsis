import type { Meta, StoryObj } from "@storybook/react-vite";
import { TypeDot } from "./TypeDot";

const meta = {
    component: TypeDot,
    args: { kind: "people" },
} satisfies Meta<typeof TypeDot>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

/**
 * Every type, side by side.
 */
export const All: Story = {
    render: () => (
        <div style={{ display: "flex", gap: 8 }}>
            <TypeDot kind="people" />
            <TypeDot kind="receipts" />
            <TypeDot kind="alerts" />
            <TypeDot kind="reading" />
        </div>
    ),
};
