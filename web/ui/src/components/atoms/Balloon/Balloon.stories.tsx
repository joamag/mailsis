import type { Meta, StoryObj } from "@storybook/react-vite";
import { Balloon } from "./Balloon";

const meta = {
    component: Balloon,
    decorators: [
        (Story) => (
            <div style={{ width: 220 }}>
                <Story />
            </div>
        ),
    ],
} satisfies Meta<typeof Balloon>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Rest: Story = {};

/**
 * The cloud over its eyes, while the password is typed.
 */
export const Shy: Story = {
    args: { mood: "shy" },
};

export const Peek: Story = {
    args: { mood: "peek" },
};

/**
 * After a wrong password.
 */
export const Sad: Story = {
    args: { mood: "sad" },
};

/**
 * When the password is right.
 */
export const Glad: Story = {
    args: { mood: "glad" },
};

/**
 * Over an empty folder.
 */
export const Asleep: Story = {
    args: { mood: "asleep" },
};

export const Looking: Story = {
    args: { gaze: { x: -8, y: 3 } },
};

/**
 * Floating up, its burner roaring.
 */
export const Roaring: Story = {
    args: { roaring: true },
};

export const Mark: Story = {
    args: { mark: true },
};

/**
 * Carrying a letter away, as when an email is sent.
 */
export const Carrying: Story = {
    args: { carrying: true, roaring: true },
};
