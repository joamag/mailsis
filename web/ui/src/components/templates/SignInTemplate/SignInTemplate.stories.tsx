import type { Meta, StoryObj } from "@storybook/react-vite";
import { SignInBalloon } from "../../organisms/SignInBalloon/SignInBalloon";
import { SignInForm } from "../../organisms/SignInForm/SignInForm";
import { SignInTemplate } from "./SignInTemplate";

const meta = {
    component: SignInTemplate,
    parameters: { layout: "fullscreen" },
    decorators: [
        (Story) => (
            <div style={{ height: "100vh" }}>
                <Story />
            </div>
        ),
    ],
    args: {
        balloon: <SignInBalloon />,
        form: <SignInForm onSubmit={() => {}} />,
    },
} satisfies Meta<typeof SignInTemplate>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};
