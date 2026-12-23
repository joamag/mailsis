import type { Meta, StoryObj } from "@storybook/react-vite";
import { HintBar } from "./HintBar";

const meta = {
    component: HintBar,
    args: {
        label: "Keys",
        hints: [
            ["J", "next"],
            ["K", "previous"],
            ["R", "reply"],
            ["E", "archive"],
            ["Esc", "list"],
        ],
    },
} satisfies Meta<typeof HintBar>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};
