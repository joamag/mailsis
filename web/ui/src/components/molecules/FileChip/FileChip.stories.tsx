import type { Meta, StoryObj } from "@storybook/react-vite";
import { FileChip } from "./FileChip";

const meta = {
    component: FileChip,
    args: { name: "contract-v4.pdf", size: "312 KB", href: "#" },
} satisfies Meta<typeof FileChip>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};
