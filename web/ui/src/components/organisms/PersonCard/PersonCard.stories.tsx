import type { Meta, StoryObj } from "@storybook/react-vite";
import { NOW, entry } from "../../../test/mail";
import { PersonCard } from "./PersonCard";

const meta = {
    component: PersonCard,
    args: {
        person: { name: "Tomás Reis", address: "tomas@northpier.example" },
        stats: {
            address: "tomas@northpier.example",
            from_them: 12,
            from_you: 5,
            files: 3,
            automatic: false,
            sent: null,
            conversations: [
                entry({
                    thread: "photos",
                    subject: "Photos from the lighthouse",
                }),
                entry({ thread: "cake", subject: "The cake is ready" }),
            ],
        },
        own: false,
        unread: 4,
        verified: true,
        now: NOW,
        anchor: { top: 20, bottom: 40, left: 20, right: 120 },
        onOpen: () => {},
        onWrite: () => {},
        onAll: () => {},
        onPointerEnter: () => {},
        onPointerLeave: () => {},
    },
    decorators: [
        (Story) => (
            <div style={{ height: 460 }}>
                <Story />
            </div>
        ),
    ],
} satisfies Meta<typeof PersonCard>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

/**
 * An automatic sender, which can't be written to.
 */
export const Automatic: Story = {
    args: {
        person: { name: "Build server", address: "builds@ci.example" },
        stats: {
            address: "builds@ci.example",
            from_them: 418,
            from_you: 0,
            files: 0,
            automatic: true,
            sent: null,
            conversations: [],
        },
        verified: undefined,
    },
};

/**
 * The user's own card.
 */
export const Own: Story = {
    args: {
        person: { name: "Nora Vale", address: "nora@example.com" },
        own: true,
        stats: {
            address: "nora@example.com",
            from_them: 9,
            from_you: 0,
            files: 0,
            automatic: false,
            sent: 9,
            conversations: [],
        },
    },
};
