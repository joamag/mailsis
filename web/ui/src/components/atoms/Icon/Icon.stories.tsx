import type { Meta, StoryObj } from "@storybook/react-vite";
import { Icon } from "./Icon";
import type { IconName } from "./Icon";

const meta = {
    component: Icon,
    args: {
        name: "inbox",
    },
} satisfies Meta<typeof Icon>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

const NAMES: IconName[] = [
    "search",
    "star",
    "archive",
    "later",
    "attachment",
    "reply",
    "replyAll",
    "forward",
    "external",
    "send",
    "close",
    "minimise",
    "maximise",
    "back",
    "inbox",
    "sent",
    "trash",
    "compose",
    "read",
    "unread",
    "menu",
    "list",
    "split",
    "focus",
    "up",
    "down",
    "signOut",
    "theme",
    "file",
    "download",
    "copy",
    "raw",
    "warning",
];

/**
 * Every icon, side by side.
 */
export const All: Story = {
    render: () => (
        <div style={{ display: "flex", flexWrap: "wrap", gap: "16px" }}>
            {NAMES.map((name) => (
                <Icon key={name} name={name} />
            ))}
        </div>
    ),
};
