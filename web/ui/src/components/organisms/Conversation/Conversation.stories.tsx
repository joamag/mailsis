import type { Meta, StoryObj } from "@storybook/react-vite";
import { NOW, message } from "../../../test/mail";
import { Conversation } from "./Conversation";

const NORA = { name: "Nora Vale", address: "nora@example.com" };

const meta = {
    component: Conversation,
    args: {
        conversation: {
            thread: "menu",
            earlier: 0,
            messages: [
                message({
                    id: "menu-1",
                    date: NOW - 40 * 60 * 60 * 1000,
                    text: "Are we still on for Saturday? I can do the fish if somebody else takes care of dessert.",
                    cc: [
                        {
                            name: "Sofia Marchetti",
                            address: "sofia@marchetti.example",
                        },
                        { name: "Ravi Menon", address: "ravi@menon.example" },
                    ],
                }),
                message({
                    id: "menu-own",
                    from: NORA,
                    date: NOW - 39 * 60 * 60 * 1000,
                    text: "We are. I'll bring the orange cake, and Sofia has the wine.",
                }),
                message({ id: "menu-2" }),
            ],
        },
        me: NORA,
        now: NOW,
        info: false,
        onInfo: () => {},
        onRaw: () => {},
        onPreview: () => {},
    },
    decorators: [
        (Story) => (
            <div style={{ maxWidth: 900 }}>
                <Story />
            </div>
        ),
    ],
} satisfies Meta<typeof Conversation>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

/**
 * With the delivery details open.
 */
export const Details: Story = {
    args: { info: true },
};

/**
 * A sender that failed the checks.
 */
export const Failed: Story = {
    args: {
        conversation: {
            thread: "rocket",
            earlier: 0,
            messages: [
                message({
                    id: "rocket",
                    from: {
                        name: "Growth Rocket",
                        address: "hello@growth-rocket.example",
                    },
                    subject: "Ten times more replies, guaranteed",
                    text: "Dear business owner,\n\nAre you tired of emails that nobody answers?",
                    checks: { spf: "pass", dkim: "fail", dmarc: "fail" },
                }),
            ],
        },
    },
};

/**
 * An email the user sent, waiting to be delivered again.
 */
export const Retrying: Story = {
    args: {
        conversation: {
            thread: "tickets",
            earlier: 0,
            messages: [
                message({
                    id: "tickets",
                    from: NORA,
                    to: [
                        {
                            name: "Tomás Reis",
                            address: "tomas@northpier.example",
                        },
                    ],
                    subject: "Tickets for Saturday",
                    text: "Hi!\n\nI got the tickets for Saturday.\n\nNora",
                    signed: "example.com",
                    deliveries: [
                        {
                            recipient: "tomas@northpier.example",
                            state: "retrying",
                            reason: "The other server is busy",
                            next_try: NOW + 15 * 60 * 1000,
                            give_up: NOW + 3 * 24 * 60 * 60 * 1000,
                            host: "",
                            encrypted: false,
                        },
                    ],
                }),
            ],
        },
    },
};

/**
 * A reply just sent, shown before the server has it.
 */
export const Pending: Story = {
    args: {
        pending: [
            {
                id: "pending-1",
                body: "Everyone eats fish, so go ahead.\n\nNora",
                date: NOW,
            },
        ],
    },
};

/**
 * A long conversation, whose older emails come when asked.
 */
export const Earlier: Story = {
    args: {
        conversation: {
            thread: "menu",
            earlier: 12,
            messages: [message({ id: "menu-2" })],
        },
        onEarlier: () => {},
    },
};
