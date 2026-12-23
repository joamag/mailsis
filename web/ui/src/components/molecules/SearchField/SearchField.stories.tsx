import type { Meta, StoryObj } from "@storybook/react-vite";
import { SearchField } from "./SearchField";

const meta = {
    component: SearchField,
    args: {
        value: "",
        label: "Search mail",
        placeholder: "Search mail",
        onChange: () => {},
        onClear: () => {},
    },
} satisfies Meta<typeof SearchField>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Filled: Story = {
    args: { value: "saturday" },
};
