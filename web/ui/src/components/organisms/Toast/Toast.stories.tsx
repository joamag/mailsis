import type { Meta, StoryObj } from "@storybook/react-vite";
import { Toast } from "./Toast";

const meta = {
    component: Toast,
    args: { text: "Archived", undoLabel: "Undo", onUndo: () => {} },
    decorators: [
        (Story) => (
            <div style={{ position: "relative", height: 120 }}>
                <Story />
            </div>
        ),
    ],
} satisfies Meta<typeof Toast>;

export default meta;

type Story = StoryObj<typeof meta>;

export const WithUndo: Story = {};

export const Plain: Story = {
    args: { text: "Deleted for good", onUndo: undefined },
};
