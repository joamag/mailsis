import type { Meta, StoryObj } from "@storybook/react-vite";
import { Field } from "./Field";

const meta = {
    component: Field,
    args: {
        label: "To",
        value: "Tomás Reis <tomas@northpier.example>",
        onChange: () => {},
    },
    decorators: [
        (Story) => (
            <div style={{ maxWidth: 520 }}>
                <Story />
            </div>
        ),
    ],
} satisfies Meta<typeof Field>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

/**
 * An address that was refused, asking for one.
 */
export const Invalid: Story = {
    args: {
        value: "",
        invalid: true,
        placeholder: "Add an address, such as name@example.com",
    },
};
