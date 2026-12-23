import type { Meta, StoryObj } from "@storybook/react-vite";
import { Sidebar } from "./Sidebar";

const meta = {
    component: Sidebar,
    args: {
        folder: "inbox",
        searching: false,
        counts: {
            folders: { inbox: 12 },
            kinds: { people: 6, receipts: 3, alerts: 2, reading: 1 },
        },
        dark: false,
        onCompose: () => {},
        onFolder: () => {},
        onKind: () => {},
        onTheme: () => {},
        onSignOut: () => {},
    },
    decorators: [
        (Story) => (
            <div style={{ height: 640, display: "flex" }}>
                <Story />
            </div>
        ),
    ],
} satisfies Meta<typeof Sidebar>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Inbox: Story = {};

export const Type: Story = {
    args: { kind: "people" },
};
