import type { Meta, StoryObj } from "@storybook/react-vite";
import { MessageToolbar } from "./MessageToolbar";

const meta = {
    component: MessageToolbar,
    args: {
        back: false,
        unread: false,
        starred: true,
        position: { index: 2, total: 10 },
        onBack: () => {},
        onArchive: () => {},
        onLater: () => {},
        onRead: () => {},
        onStar: () => {},
        onTrash: () => {},
        onPrevious: () => {},
        onNext: () => {},
        onReply: () => {},
    },
} satisfies Meta<typeof MessageToolbar>;

export default meta;

type Story = StoryObj<typeof meta>;

/**
 * In Split, beside the list.
 */
export const Split: Story = {};

/**
 * In List and Focus, with the way back.
 */
export const WithBack: Story = {
    args: { back: true, unread: true, starred: false },
};
