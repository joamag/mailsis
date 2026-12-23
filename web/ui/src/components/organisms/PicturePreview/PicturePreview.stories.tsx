import type { Meta, StoryObj } from "@storybook/react-vite";
import { PicturePreview } from "./PicturePreview";

const PICTURE =
    "data:image/svg+xml;utf8," +
    encodeURIComponent(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 160 110"><rect width="160" height="110" fill="#8FB7C4"/><path d="M0 76Q40 70 80 77T160 74V110H0z" fill="#3F7488"/><path d="M86 84l4-46h14l4 46z" fill="#FFF8F0"/></svg>',
    );

const meta = {
    component: PicturePreview,
    parameters: { layout: "fullscreen" },
    args: {
        name: "lighthouse-2.png",
        src: PICTURE,
        download: PICTURE,
        onClose: () => {},
    },
} satisfies Meta<typeof PicturePreview>;

export default meta;

type Story = StoryObj<typeof meta>;

export const Default: Story = {};
