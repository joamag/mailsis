import type { Meta, StoryObj } from "@storybook/react-vite";
import { FolderMenu } from "./FolderMenu";

const meta = {
    component: FolderMenu,
    args: {
        folder: "inbox",
        chosen: true,
        counts: { folders: { inbox: 4 }, kinds: {} },
        dark: false,
        onFolder: () => {},
        onTheme: () => {},
        onSignOut: () => {},
    },
    decorators: [
        (Story) => (
            <div style={{ height: 380 }}>
                <Story />
            </div>
        ),
    ],
} satisfies Meta<typeof FolderMenu>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Archive: Story = {
    args: { folder: "archive" },
};
