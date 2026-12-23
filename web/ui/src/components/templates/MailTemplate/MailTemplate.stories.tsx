import type { Meta, StoryObj } from "@storybook/react-vite";
import { NOW, conversation, message } from "../../../test/mail";
import { Conversation } from "../../organisms/Conversation/Conversation";
import { Header } from "../../organisms/Header/Header";
import { MessageList } from "../../organisms/MessageList/MessageList";
import { MessageToolbar } from "../../organisms/MessageToolbar/MessageToolbar";
import { Sidebar } from "../../organisms/Sidebar/Sidebar";
import { MailTemplate } from "./MailTemplate";

const NORA = { name: "Nora Vale", address: "nora@example.com" };

const ROWS = [
    conversation("menu", { unread: false, count: 2 }),
    conversation(
        "contract",
        { unread: true, files: 2 },
        {
            from: { name: "Lena Okafor", address: "lena@okafor-legal.example" },
            subject: "Can you look at the contract before noon?",
            preview: "The other side sent their last round of changes.",
        },
    ),
];

const meta = {
    component: MailTemplate,
    parameters: { layout: "fullscreen" },
    decorators: [
        (Story) => (
            <div style={{ height: "100vh" }}>
                <Story />
            </div>
        ),
    ],
    args: {
        view: "split",
        sided: true,
        reading: false,
        listLabel: "Emails",
        readingLabel: "Open email",
        mailKey: "menu",
        header: (
            <Header
                view="split"
                sided
                narrow={false}
                query=""
                folder="inbox"
                counts={{ folders: { inbox: 1 }, kinds: { people: 1 } }}
                dark={false}
                onSidebar={() => {}}
                onView={() => {}}
                onSearch={() => {}}
                onClearSearch={() => {}}
                onFolder={() => {}}
                onKind={() => {}}
                onTheme={() => {}}
                onSignOut={() => {}}
                onCommands={() => {}}
                onCompose={() => {}}
            />
        ),
        sidebar: (
            <Sidebar
                folder="inbox"
                searching={false}
                counts={{ folders: { inbox: 1 }, kinds: { people: 1 } }}
                dark={false}
                onCompose={() => {}}
                onFolder={() => {}}
                onKind={() => {}}
                onTheme={() => {}}
                onSignOut={() => {}}
            />
        ),
        list: (
            <MessageList
                rows={ROWS}
                ready
                layout="split"
                narrow={false}
                star={false}
                selected="menu"
                fresh={[]}
                me={NORA.address}
                now={NOW}
                empty="Nothing here"
                label="Emails"
                onAction={() => {}}
                onNeed={() => {}}
            />
        ),
        toolbar: (
            <MessageToolbar
                back={false}
                unread={false}
                starred={false}
                position={{ index: 1, total: 2 }}
                onBack={() => {}}
                onArchive={() => {}}
                onLater={() => {}}
                onRead={() => {}}
                onStar={() => {}}
                onTrash={() => {}}
                onPrevious={() => {}}
                onNext={() => {}}
                onReply={() => {}}
            />
        ),
        mail: (
            <Conversation
                conversation={{
                    thread: "menu",
                    messages: [message()],
                    earlier: 0,
                }}
                me={NORA}
                now={NOW}
                info={false}
                onInfo={() => {}}
                onRaw={() => {}}
                onPreview={() => {}}
            />
        ),
    },
} satisfies Meta<typeof MailTemplate>;

export default meta;

type Story = StoryObj<typeof meta>;

/**
 * Split, with the sidebar, as the app starts.
 */
export const Split: Story = {};

/**
 * Split without the sidebar.
 */
export const Minimal: Story = {
    args: { sided: false },
};
