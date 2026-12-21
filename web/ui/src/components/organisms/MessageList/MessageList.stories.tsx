import type { Meta, StoryObj } from "@storybook/react-vite";
import { NOW, conversation } from "../../../test/mail";
import { MessageList } from "./MessageList";

const ROWS = [
    conversation("menu", { unread: true, count: 2 }),
    conversation(
        "contract",
        { unread: true, files: 2 },
        {
            from: { name: "Lena Okafor", address: "lena@okafor-legal.example" },
            subject: "Can you look at the contract before noon?",
            preview: "The other side sent their last round of changes.",
        },
    ),
    conversation(
        "build",
        {},
        {
            from: { name: "Build server", address: "builds@ci.example" },
            subject: "mailsis-smtp: every test passed",
            preview: "Build 418 of mailsis-smtp finished in 2 minutes.",
            date: NOW - 26 * 60 * 60 * 1000,
        },
    ),
];

const meta = {
    component: MessageList,
    args: {
        rows: ROWS,
        ready: true,
        layout: "split",
        narrow: false,
        star: false,
        selected: "contract",
        fresh: [],
        me: "nora@example.com",
        now: NOW,
        empty: "Nothing here",
        label: "Emails",
        onAction: () => {},
        onNeed: () => {},
    },
    decorators: [
        (Story) => (
            <div style={{ height: 400, display: "flex" }}>
                <Story />
            </div>
        ),
    ],
} satisfies Meta<typeof MessageList>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Split: Story = {};

export const List: Story = {
    args: { layout: "list", star: true },
};

export const Focus: Story = {
    args: { layout: "focus" },
};

export const Empty: Story = {
    args: { rows: [] },
};
