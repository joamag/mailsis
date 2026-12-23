import type { Meta, StoryObj } from "@storybook/react-vite";
import { RawMessage } from "./RawMessage";

const meta = {
    component: RawMessage,
    parameters: { layout: "fullscreen" },
    args: {
        subject: "Menu for Saturday",
        raw: [
            "Received: from mx.northpier.example ([203.0.113.24]) by localhost (Mailsis port 2525) with ESMTPS; Sat, 19 Dec 2026 17:42:07 +0000",
            "X-Mailsis-Route: default; handler = file_storage",
            "From: =?UTF-8?Q?Tom=C3=A1s_Reis?= <tomas@northpier.example>",
            "To: Nora Vale <nora@example.com>",
            "Subject: Menu for Saturday",
            "Date: Sat, 19 Dec 2026 17:42:07 +0000",
            "",
            "Perfect. Then this is the plan.",
        ].join("\r\n"),
        onClose: () => {},
    },
} satisfies Meta<typeof RawMessage>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Loading: Story = {
    args: { raw: undefined },
};
