import type { Meta, StoryObj } from "@storybook/react-vite";
import { useState } from "react";
import type { ComponentProps } from "react";
import { ViewSwitch } from "./ViewSwitch";

/**
 * The switch, choosing the view it is pressed on.
 */
function Switching(props: ComponentProps<typeof ViewSwitch>) {
    const [view, setView] = useState(props.view);
    return <ViewSwitch {...props} view={view} onChange={setView} />;
}

const meta = {
    component: ViewSwitch,
    args: {
        view: "split",
        labels: { list: "List", split: "Split", focus: "Focus" },
        keys: { list: "1", split: "2", focus: "3" },
        groupLabel: "View",
        onChange: () => {},
    },
} satisfies Meta<typeof ViewSwitch>;

export default meta;

type Story = StoryObj<typeof meta>;

/**
 * The thumb springs to the view that is chosen.
 */
export const Default: Story = {
    render: (args) => <Switching {...args} />,
};
