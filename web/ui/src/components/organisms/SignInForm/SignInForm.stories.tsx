import type { Meta, StoryObj } from "@storybook/react-vite";
import { SignInForm } from "./SignInForm";

const meta = {
    component: SignInForm,
    args: {
        onSubmit: () => {},
    },
} satisfies Meta<typeof SignInForm>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

/**
 * After a wrong password, which is cleared.
 */
export const Wrong: Story = {
    args: { error: "wrong", attempt: 1 },
};

export const Busy: Story = {
    args: { busy: true },
};
