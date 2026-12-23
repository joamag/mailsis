import type { Meta, StoryObj } from "@storybook/react-vite";
import { Avatar } from "./Avatar";

const meta = {
    component: Avatar,
    args: {
        name: "Tomás Reis",
        address: "tomas@northpier.example",
    },
} satisfies Meta<typeof Avatar>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Own: Story = {
    args: { name: "Nora Vale", address: "nora@example.com", own: true },
};

export const Large: Story = {
    args: { size: "large" },
};
