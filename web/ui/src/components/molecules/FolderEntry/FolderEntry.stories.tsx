import type { Meta, StoryObj } from "@storybook/react-vite";
import { FolderEntry } from "./FolderEntry";

const meta = {
    component: FolderEntry,
    args: { label: "Inbox", icon: "inbox", count: 4, onClick: () => {} },
    decorators: [
        (Story) => (
            <div style={{ width: 226 }}>
                <Story />
            </div>
        ),
    ],
} satisfies Meta<typeof FolderEntry>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Chosen: Story = {
    args: { chosen: true },
};

export const Type: Story = {
    args: { label: "Receipts", icon: undefined, kind: "receipts", count: 2 },
};
