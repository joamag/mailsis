import type { Meta, StoryObj } from "@storybook/react-vite";
import { MessageRow } from "./MessageRow";

const meta = {
    component: MessageRow,
    args: {
        layout: "list",
        who: "Tomás Reis",
        subject: "Menu for Saturday",
        preview:
            "Perfect. Then this is the plan: grilled sea bass, roast potatoes with rosemary.",
        time: "17:42",
        unread: true,
        starred: false,
        files: false,
        chosen: false,
        label: "Open Menu for Saturday, from Tomás Reis, unread",
        labels: {
            star: "Star",
            archive: "Archive",
            later: "Read later",
            read: "Mark as read",
        },
        onOpen: () => {},
        onStar: () => {},
        onArchive: () => {},
        onLater: () => {},
        onRead: () => {},
    },
} satisfies Meta<typeof MessageRow>;

export default meta;

type Story = StoryObj<typeof meta>;

export const List: Story = {};

export const ListWithStar: Story = {
    args: { star: true, starred: true },
};

export const Split: Story = {
    args: { layout: "split" },
};

export const Focus: Story = {
    args: { layout: "focus", unread: false },
};
