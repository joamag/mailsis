import type { Meta, StoryObj } from "@storybook/react-vite";
import { message } from "../../../test/mail";
import { DeliveryDetails } from "./DeliveryDetails";

const meta = {
    component: DeliveryDetails,
    args: { message: message(), onRaw: () => {} },
    decorators: [
        (Story) => (
            <div style={{ maxWidth: 760 }}>
                <Story />
            </div>
        ),
    ],
} satisfies Meta<typeof DeliveryDetails>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Verified: Story = {};

/**
 * A sender that failed the DKIM and DMARC checks.
 */
export const Failed: Story = {
    args: {
        message: message({
            checks: { spf: "pass", dkim: "fail", dmarc: "fail" },
        }),
    },
};

/**
 * An email that another user of Mailsis wrote in the web interface.
 */
export const Web: Story = {
    args: {
        message: message({
            received: { protocol: "Web", port: null, encrypted: true },
        }),
    },
};

/**
 * An email stored before Mailsis recorded how it came.
 */
export const Unrecorded: Story = {
    args: { message: message({ checks: null, received: null, route: null }) },
};
