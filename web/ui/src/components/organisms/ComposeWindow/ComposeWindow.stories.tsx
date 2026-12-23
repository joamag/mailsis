import type { Meta, StoryObj } from "@storybook/react-vite";
import { emptyDraft } from "../../../state/draft";
import { ComposeWindow } from "./ComposeWindow";

const meta = {
    component: ComposeWindow,
    args: {
        draft: emptyDraft({
            to: "Tomás Reis <tomas@northpier.example>",
            subject: "Tickets for Saturday",
            body: "Hi!\n\nI got the tickets for Saturday.\n\nNora",
        }),
        window: "open",
        invalid: false,
        onChange: () => {},
        onWindow: () => {},
        onDiscard: () => {},
        onSend: () => {},
        onAttach: () => {},
        onDetach: () => {},
    },
    decorators: [
        (Story) => (
            <div style={{ position: "relative", height: 600 }}>
                <Story />
            </div>
        ),
    ],
} satisfies Meta<typeof ComposeWindow>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

/**
 * A new email, with Cc and Bcc and a file.
 */
export const Copies: Story = {
    args: {
        draft: emptyDraft({
            to: "Tomás Reis <tomas@northpier.example>",
            cc: "Sofia Marchetti <sofia@marchetti.example>",
            copies: true,
            subject: "The menu",
            uploads: [
                {
                    id: "u",
                    name: "menu.pdf",
                    content_type: "application/pdf",
                    size: 48_000,
                },
            ],
        }),
    },
};

/**
 * Sent without an address.
 */
export const Invalid: Story = {
    args: { draft: emptyDraft({ subject: "Tickets" }), invalid: true },
};

/**
 * Minimised to its title.
 */
export const Small: Story = {
    args: { window: "small" },
};

/**
 * Maximised over the app.
 */
export const Big: Story = {
    args: { window: "big" },
};
