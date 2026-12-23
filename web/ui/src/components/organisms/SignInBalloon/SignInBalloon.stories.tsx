import type { Meta, StoryObj } from "@storybook/react-vite";
import { SignInBalloon } from "./SignInBalloon";

const meta = {
    component: SignInBalloon,
    parameters: { layout: "fullscreen" },
    decorators: [
        (Story) => (
            <div style={{ height: "100vh", background: "var(--brown)" }}>
                <Story />
            </div>
        ),
    ],
} satisfies Meta<typeof SignInBalloon>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

/**
 * While the password is typed.
 */
export const Shy: Story = {
    args: { mood: "shy" },
};

export const Sad: Story = {
    args: { mood: "sad" },
};
