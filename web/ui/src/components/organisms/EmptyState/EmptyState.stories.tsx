import type { Meta, StoryObj } from "@storybook/react-vite";
import { EmptyState } from "./EmptyState";

const meta = {
    component: EmptyState,
    args: {
        title: "All clear",
        text: "Nothing left here, so the balloon is taking a nap.",
    },
} satisfies Meta<typeof EmptyState>;

export default meta;

type Story = StoryObj<typeof meta>;

/**
 * An empty folder, with the balloon asleep.
 */
export const Asleep: Story = {};

/**
 * A search with no results.
 */
export const NoResults: Story = {
    args: {
        title: "No results",
        text: 'Nothing matches "lighthouse".',
        asleep: false,
    },
};
