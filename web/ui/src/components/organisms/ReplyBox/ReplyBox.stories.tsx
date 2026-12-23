import type { Meta, StoryObj } from "@storybook/react-vite";
import { emptyDraft } from "../../../state/draft";
import { ReplyBox } from "./ReplyBox";

const meta = {
    component: ReplyBox,
    args: {
        me: { name: "Nora Vale", address: "nora@example.com" },
        to: ["Tomás Reis"],
        others: ["Sofia Marchetti", "Ravi Menon"],
        invalid: false,
        onReply: () => {},
        onChange: () => {},
        onSend: () => {},
        onPop: () => {},
        onDiscard: () => {},
    },
    decorators: [
        (Story) => (
            <div style={{ maxWidth: 760 }}>
                <Story />
            </div>
        ),
    ],
} satisfies Meta<typeof ReplyBox>;

export default meta;

type Story = StoryObj<typeof meta>;

/**
 * Folded, as a field that says who the reply goes to.
 */
export const Folded: Story = {};

/**
 * A reply being written.
 */
export const Reply: Story = {
    args: {
        draft: emptyDraft({
            mode: "reply",
            inline: true,
            body: "Everyone eats fish, so go ahead.\n\nNora",
        }),
    },
};

/**
 * A reply to all, naming everyone it goes to.
 */
export const ReplyAll: Story = {
    args: { draft: emptyDraft({ mode: "all", inline: true }) },
};

/**
 * A reply that goes to another address than the sender's, as their email
 * asks, with a warning and every address it goes to.
 */
export const Diverted: Story = {
    args: {
        to: ["Ana Costa <ana@evil.example>", "copy@evil.example"],
        sender: "ana@corp.example",
        draft: emptyDraft({ mode: "reply", inline: true }),
    },
};

/**
 * A reply to many people, all of them named.
 */
export const Many: Story = {
    args: {
        to: Array.from({ length: 24 }, (_, index) => `Person ${index + 1}`),
        draft: emptyDraft({ mode: "reply", inline: true }),
    },
};

/**
 * A forward, with the email it quotes.
 */
export const Forward: Story = {
    args: {
        draft: emptyDraft({
            mode: "forward",
            inline: true,
            quote: "---------- Forwarded message ----------\nFrom: Tomás Reis <tomas@northpier.example>\nSubject: Menu for Saturday\n\nAre we still on for Saturday?",
        }),
    },
};

/**
 * A reply put away with its text, not sent yet.
 */
export const Waiting: Story = {
    args: {
        draft: emptyDraft({
            mode: "reply",
            inline: true,
            folded: true,
            body: "Fish.",
        }),
    },
};
