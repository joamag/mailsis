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
    /**
     * Where its newest email stands, when the user sent it.
     */
    delivery?: DeliveryState | null;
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
 * What the mailbox holds of a person, as their card shows it.
 */
export type PersonStats = {
    address: string;
    from_them: number;
    from_you: number;
    files: number;
    automatic: boolean;
    /**
     * Emails in the Sent folder, when the person is the user.
     */
    sent: number | null;
    /**
     * The newest email of a few of their other conversations.
     */
    conversations: Entry[];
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
 * Where a sent email stands with one of its recipients.
 */
export type DeliveryState = "sending" | "delivered" | "retrying" | "failed";

export type DeliveryView = {
    recipient: string;
    state: DeliveryState;
    reason: string;
    /**
     * When it is tried again, in milliseconds since the epoch.
     */
    next_try: number;
    /**
     * When it is given up, in milliseconds since the epoch.
     */
    give_up: number;
    host: string;
    encrypted: boolean;
};

/**
 * A file uploaded for the draft.
 */
export type Upload = {
    id: string;
    name: string;
    content_type: string;
    size: number;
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
    /**
     * The domain that signed the email with DKIM, when one did.
     */
    signed: string | null;
    /**
     * Where the user's own email stands with each recipient.
     */
    deliveries: DeliveryView[];
    /**
     * The people of its Reply-To header, whom a reply goes to.
     */
    reply_to: Person[];
};

/**
 * A conversation, ready to be shown: its newest emails, the oldest first.
 */
export type ConversationView = {
    thread: string;
    messages: MessageView[];
    /**
     * How many older emails of it were left out, which come when asked.
     */
    earlier: number;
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
