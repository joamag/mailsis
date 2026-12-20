/**
 * The shapes the server answers with, as it writes them.
 */

export type Folder = "inbox" | "later" | "sent" | "archive" | "trash";

export type Kind = "people" | "receipts" | "alerts" | "reading";

/**
 * A person, as named in the headers of an email.
 */
export type Person = {
    name: string;
    address: string;
};

/**
 * An email, as the index of the mailbox keeps it.
 */
export type Entry = {
    id: string;
    folder: Folder;
    seen: boolean;
    starred: boolean;
    /**
     * Milliseconds since the epoch.
     */
    date: number;
    from: Person;
    to: Person[];
    cc: Person[];
    subject: string;
    preview: string;
    size: number;
    files: number;
    message_id: string;
    thread: string;
    kind: Kind;
    automatic: boolean;
};

/**
 * A conversation, as listed in a folder.
 */
export type Conversation = {
    thread: string;
    latest: Entry;
    count: number;
    unread: boolean;
    starred: boolean;
    files: number;
};

export type ConversationPage = {
    total: number;
    conversations: Conversation[];
};

export type UnreadCounts = {
    folders: Partial<Record<Folder, number>>;
    kinds: Partial<Record<Kind, number>>;
};

/**
 * A file attached to an email.
 */
export type FileView = {
    index: number;
    name: string;
    content_type: string;
    size: number;
    image: boolean;
};

export type Checks = {
    spf: string;
    dkim: string;
    dmarc: string;
};

export type Received = {
    protocol: string;
    port: number | null;
    encrypted: boolean;
};

export type Route = {
    rule: string;
    handler: string;
};

/**
 * An email, ready to be shown.
 */
export type MessageView = Entry & {
    text: string;
    html: boolean;
    remote: boolean;
    attachments: FileView[];
    checks: Checks | null;
    received: Received | null;
    route: Route | null;
};

export type ConversationView = {
    thread: string;
    messages: MessageView[];
};

/**
 * The signed-in user.
 */
export type SessionView = {
    address: string;
    name: string;
    csrf: string;
};

/**
 * What changed in the mailbox, as the server pushes it.
 */
export type MailEvent = {
    added: string[];
    removed: string[];
};
