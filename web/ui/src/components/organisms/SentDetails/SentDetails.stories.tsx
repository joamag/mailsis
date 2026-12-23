import type { Meta, StoryObj } from "@storybook/react-vite";
import type { DeliveryView } from "../../../api/types";
import { NOW, message } from "../../../test/mail";
import { SentDetails } from "./SentDetails";

/**
 * A delivery to Tomás, delivered unless told otherwise.
 */
const delivery = (fields: Partial<DeliveryView> = {}): DeliveryView => ({
    recipient: "tomas@northpier.example",
    state: "delivered",
    reason: "",
    next_try: 0,
    give_up: 0,
    host: "mx.northpier.example",
    encrypted: true,
    ...fields,
});

const meta = {
    component: SentDetails,
    args: {
        message: message({ signed: "example.com", deliveries: [delivery()] }),
        me: "nora@example.com",
        now: NOW,
        onRaw: () => {},
    },
    decorators: [
        (Story) => (
            <div style={{ maxWidth: 760 }}>
                <Story />
            </div>
        ),
    ],
} satisfies Meta<typeof SentDetails>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Delivered: Story = {};

/**
 * Waiting for the other server to answer again.
 */
export const Retrying: Story = {
    args: {
        message: message({
            signed: "example.com",
            deliveries: [
                delivery({
                    state: "retrying",
                    reason: "The other server is busy",
                    next_try: NOW + 15 * 60 * 1000,
                    give_up: NOW + 3 * 24 * 60 * 60 * 1000,
                }),
            ],
        }),
    },
};

/**
 * Refused by the other server.
 */
export const Failed: Story = {
    args: {
        message: message({
            deliveries: [
                delivery({
                    state: "failed",
                    reason: "The other server refused it: no such user",
                }),
            ],
        }),
    },
};
