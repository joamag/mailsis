import type { Meta, StoryObj } from "@storybook/react-vite";
import { commandsOf, matching } from "../../../state/commands";
import { conversation } from "../../../test/mail";
import { CommandBox } from "./CommandBox";

const meta = {
    component: CommandBox,
    args: {
        query: "",
        commands: matching(commandsOf(), ""),
        emails: [],
        onQuery: () => {},
        onCommand: () => {},
        onEmail: () => {},
        onSearch: () => {},
        onClose: () => {},
    },
    decorators: [
        (Story) => (
            <div style={{ height: 560 }}>
                <Story />
            </div>
        ),
    ],
} satisfies Meta<typeof CommandBox>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

/**
 * Finding a command and emails as the user types.
 */
export const Finding: Story = {
    args: {
        query: "sat",
        commands: matching(commandsOf(), "sat"),
        emails: [
            conversation("menu", {}, { subject: "Menu for Saturday" }),
            conversation(
                "tickets",
                {},
                {
                    subject: "Your ticket from Porto to Lisbon, 23 December",
                    from: {
                        name: "Coastline Rail",
                        address: "tickets@rail.example",
                    },
                },
            ),
        ],
    },
};
