import type { Meta, StoryObj } from "@storybook/react-vite";
import { TextInput } from "./TextInput";

const meta = {
    component: TextInput,
    args: {
        label: "Email address",
        value: "",
        placeholder: "nora@example.com",
        onChange: () => {},
    },
} satisfies Meta<typeof TextInput>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Invalid: Story = {
    args: { value: "nora", invalid: true },
};
