import type {
    Conversation,
    ConversationView,
    MessageView,
    Person,
    Upload,
} from "../api/types";
import { messages } from "../strings/messages";

/**
 * The three ways to answer an email in place.
 */
export type Mode = "reply" | "all" | "forward";

/**
 * Where the compose window stands: docked in the corner, minimised to its
 * title, or maximised in the middle of the screen.
 */
export type WindowState = "open" | "small" | "big";

/**
 * The one draft. It is written in the compose window, or in place under the
 * last message of a conversation, and moves between the two.
 */
export type Draft = {
    /**
     * Names the draft while it is written, so that a file uploaded for it
     * finds it, and none other.
     */
    id?: string;
    to: string;
    cc: string;
    bcc: string;
    subject: string;
    body: string;
    /**
     * Whether the Cc and Bcc fields of the compose window show.
     */
    copies: boolean;
    /**
     * How a draft written in place answers its email.
     */
    mode?: Mode;
    /**
     * The conversation a draft written in place belongs to.
     */
    thread?: string;
    /**
     * Who the email answered is from, as the box names them.
     */
    who?: string;
    /**
     * The email answered, which the new one continues the conversation of.
     */
    replyTo?: string;
    /**
     * The email forwarded, whose text is quoted and whose files go with it.
     */
    forward?: string;
    /**
     * The text quoted under a forward.
     */
    quote?: string;
    /**
     * Whether it is written in place, under the conversation.
     */
    inline: boolean;
    /**
     * Whether the box in place is folded, keeping its text.
     */
    folded: boolean;
    uploads: Upload[];
};

export type DraftState = {
    draft?: Draft;
    window: WindowState;
    /**
     * Whether the address was refused, which the field shows.
     */
    invalid: boolean;
};

export const initialDraft = (): DraftState => ({
    window: "open",
    invalid: false,
});

/**
 * A new, empty draft, for the compose window.
 */
export const emptyDraft = (fields: Partial<Draft> = {}): Draft => ({
    to: "",
    cc: "",
    bcc: "",
    subject: "",
    body: "",
    copies: false,
    inline: false,
    folded: false,
    uploads: [],
    ...fields,
});

/**
 * Tells whether a draft holds something worth keeping: text, a file, or,
 * for a new email or a forward, someone it goes to.
 */
export const busy = (draft?: Draft) =>
    !!draft &&
    (!!draft.body.trim() ||
        draft.uploads.length > 0 ||
        ((!draft.mode || draft.mode === "forward") && !!draft.to.trim()) ||
        (!draft.mode && !!draft.subject.trim()));

/**
 * Writes a person as an address field takes them: `Name <address>`, with
 * the name in quotes when it holds what would split or end it.
 */
export const written = (name: string, address: string) => {
    if (!name) return address;
    const quoted = /[,;"<>@\\]/.test(name)
        ? `"${name.replace(/["\\]/g, "\\$&")}"`
        : name;
    return `${quoted} <${address}>`;
};

/**
 * Names a person as the reply box does: by their name, or else their address.
 */
export const nameOf = (person: Person) => person.name || person.address;

/**
 * Names a person with their address, without the marks that would turn the
 * text around and show another address in its place.
 */
export const fullOf = ({ name, address }: Person) => {
    const plain = name.replace(/[\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "");
    return plain ? `${plain} <${address}>` : address;
};

/**
 * Keeps each address once, whatever its case, and none of those besides.
 */
const distinct = (besides: string[] = []) => {
    const seen = new Set(besides.map((each) => each.toLowerCase()));
    return (address: string) => {
        const key = address.toLowerCase();
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
    };
};

/**
 * Keeps each person once, by their address, leaving out those besides.
 */
export function onceOf(people: Person[], besides: Person[] = []) {
    const fresh = distinct(besides.map((person) => person.address));
    return people.filter((person) => fresh(person.address));
}

/**
 * Splits an address field into the recipients it names, by its commas,
 * leaving those inside quotes alone, where a backslash escapes a quote.
 */
export const recipients = (value: string) => {
    const found: string[] = [];
    let current = "";
    let quoted = false;
    let escaped = false;
    for (const char of value) {
        if (escaped) {
            current += char;
            escaped = false;
            continue;
        }
        if (char === "\\" && quoted) escaped = true;
        else if (char === '"') quoted = !quoted;
        if ((char === "," || char === ";") && !quoted) {
            found.push(current);
            current = "";
        } else {
            current += char;
        }
    }
    found.push(current);
    return found.map((each) => each.trim()).filter(Boolean);
};

/**
 * The address of a recipient, written alone or after a name.
 */
const addressOf = (recipient: string) =>
    (/<([^>]*)>\s*$/.exec(recipient)?.[1] ?? recipient).trim();

/**
 * Everyone a draft goes to, each once, in the first field that names them.
 */
export function recipientsOf(draft: Draft) {
    const fresh = distinct();
    const [to, cc, bcc] = [draft.to, draft.cc, draft.bcc].map((field) =>
        recipients(field).filter((each) => fresh(addressOf(each))),
    );
    return { to, cc, bcc };
}

/**
 * Tells whether an address field names at least one address, and only addresses.
 */
export const valid = (value: string) => {
    const all = recipients(value);
    return (
        all.length > 0 &&
        all.every((each) => /^[^\s@<>]+@[^\s@<>]+$/.test(addressOf(each)))
    );
};

/**
 * Adds `Re: ` or `Fwd: ` to a subject, once.
 */
export const prefixed = (prefix: "Re" | "Fwd", subject: string) =>
    `${prefix}: ${subject.replace(/^((re|fwd?):\s*)+/i, "")}`;

/**
 * Writes the email a forward quotes, with its date, subject and sender.
 */
export const quoteOf = (message: MessageView, date: string) =>
    [
        "---------- Forwarded message ----------",
        `From: ${written(message.from.name, message.from.address)}`,
        `Date: ${date}`,
        `Subject: ${message.subject}`,
        "",
        message.text.trim(),
    ].join("\n");

/**
 * The email of a conversation that is answered: the newest that isn't the
 * user's own, or the newest of all.
 */
export const answeredOf = (conversation: ConversationView, me: string) =>
    [...conversation.messages]
        .reverse()
        .find((each) => each.from.address !== me) ??
    conversation.messages[conversation.messages.length - 1];

/**
 * Tells whether two addresses are the same, whatever their case.
 */
const same = (one: string, other: string) =>
    one.toLowerCase() === other.toLowerCase();

/**
 * The people a reply goes to: those the sender asked replies to go to, or
 * else the sender, or, for an email of the user's own, the people it went to.
 */
export const repliedOf = (message: MessageView, me: string) => {
    if (same(message.from.address, me) && message.to.length)
        return onceOf(message.to);
    return message.reply_to.length ? onceOf(message.reply_to) : [message.from];
};

/**
 * Tells whether a reply goes to another address than the sender's, as the
 * sender asked, which is also how someone would pass for them.
 */
export const divertedOf = (message: MessageView, me: string) =>
    !same(message.from.address, me) &&
    repliedOf(message, me).some(
        (person) => !same(person.address, message.from.address),
    );

/**
 * The people an answer to all goes to besides those a reply goes to, in Cc.
 */
export const othersOf = (message: MessageView, me: string) =>
    onceOf(
        [...message.to, ...message.cc],
        [...repliedOf(message, me), { name: "", address: me }],
    );

/**
 * The people of the rows of the list, whom the address fields suggest: who
 * wrote and who was written to, once each, leaving out the user and the
 * emails sent by machines.
 */
export function peopleOf(rows: (Conversation | undefined)[], me: string) {
    const found = new Map<string, Person>();
    for (const row of rows) {
        if (!row || row.latest.automatic) continue;
        for (const person of [row.latest.from, ...row.latest.to]) {
            if (
                person.address &&
                person.address !== me &&
                !found.has(person.address)
            ) {
                found.set(person.address, person);
            }
        }
    }
    return [...found.values()];
}

/**
 * Builds the draft that answers a conversation in a mode, keeping what was
 * written already when the mode changes.
 */
export function replyDraft(
    mode: Mode,
    conversation: ConversationView,
    me: string,
    now: number,
    previous?: Draft,
): Draft {
    const message = answeredOf(conversation, me);
    const others = othersOf(message, me);
    const chosen = mode === "all" && others.length === 0 ? "reply" : mode;
    const same = previous?.inline && previous.thread === conversation.thread;
    const forward = chosen === "forward";
    return emptyDraft({
        to: forward
            ? same && previous?.mode === "forward"
                ? previous.to
                : ""
            : repliedOf(message, me)
                  .map((person) => written(person.name, person.address))
                  .join(", "),
        cc:
            chosen === "all"
                ? others
                      .map((person) => written(person.name, person.address))
                      .join(", ")
                : "",
        subject: prefixed(forward ? "Fwd" : "Re", message.subject),
        body: same ? (previous?.body ?? "") : "",
        mode: chosen,
        thread: conversation.thread,
        who: nameOf(repliedOf(message, me)[0]),
        replyTo: forward ? undefined : message.id,
        forward: forward ? message.id : undefined,
        quote: forward
            ? quoteOf(message, messages.mail.messageTime(message.date, now))
            : undefined,
        inline: true,
        uploads: same ? (previous?.uploads ?? []) : [],
    });
}

/**
 * The text an email is sent with: what was written, and under it the
 * email a forward quotes.
 */
export const bodyOf = (draft: Draft) =>
    draft.quote
        ? `${draft.body.trim() ? `${draft.body.trim()}\n\n` : ""}${draft.quote}`
        : draft.body;

/**
 * Moves a draft into the compose window, where a forward's quote becomes
 * text under two empty lines to write in.
 */
export const docked = (draft: Draft): Draft => ({
    ...draft,
    body: draft.quote
        ? `${draft.body.trim() ? `${draft.body.trim()}\n\n` : "\n\n"}${draft.quote}`
        : draft.body,
    quote: undefined,
    copies: draft.copies || !!draft.cc || !!draft.bcc,
    inline: false,
    folded: false,
});

/**
 * Reads a draft kept on the server, taking only the fields a draft has,
 * each of its type, and none when it isn't one.
 */
export function draftOf(value: unknown): Draft | undefined {
    if (!value || typeof value !== "object" || Array.isArray(value)) return;
    const kept = value as Record<string, unknown>;
    const text = (key: string) =>
        typeof kept[key] === "string" ? (kept[key] as string) : undefined;
    const mode = ["reply", "all", "forward"].includes(kept.mode as string)
        ? (kept.mode as Mode)
        : undefined;
    const uploads = Array.isArray(kept.uploads)
        ? (kept.uploads as Upload[])
              .filter(
                  (upload) =>
                      !!upload &&
                      typeof upload.id === "string" &&
                      typeof upload.name === "string" &&
                      typeof upload.content_type === "string" &&
                      typeof upload.size === "number",
              )
              .map(({ id, name, content_type, size }) => ({
                  id,
                  name,
                  content_type,
                  size,
              }))
        : [];
    return emptyDraft({
        to: text("to") ?? "",
        cc: text("cc") ?? "",
        bcc: text("bcc") ?? "",
        subject: text("subject") ?? "",
        body: text("body") ?? "",
        copies: kept.copies === true,
        mode,
        thread: text("thread"),
        who: text("who"),
        replyTo: text("replyTo"),
        forward: text("forward"),
        quote: text("quote"),
        uploads,
    });
}

export type DraftAction =
    | { type: "compose"; draft: Draft }
    | { type: "reply"; draft: Draft }
    | { type: "change"; change: Partial<Draft> }
    | { type: "fold"; folded: boolean }
    | { type: "window"; window: WindowState }
    | { type: "pop" }
    | { type: "leave"; thread: string | null }
    | { type: "invalid"; invalid: boolean }
    | { type: "drop" }
    | { type: "restore"; state: DraftState };

/**
 * The rules of the draft.
 */
export function draftReducer(
    state: DraftState,
    action: DraftAction,
): DraftState {
    switch (action.type) {
        case "compose":
            return { draft: action.draft, window: "open", invalid: false };
        case "reply":
            return { ...state, draft: action.draft, invalid: false };
        case "change":
            if (!state.draft) return state;
            return {
                ...state,
                draft: { ...state.draft, ...action.change },
                invalid: "to" in action.change ? false : state.invalid,
            };
        case "fold":
            if (!state.draft?.inline) return state;
            return {
                ...state,
                draft: { ...state.draft, folded: action.folded },
            };
        case "window":
            return { ...state, window: action.window };
        case "pop":
            if (!state.draft?.inline) return state;
            return { ...state, draft: docked(state.draft), window: "open" };
        case "leave": {
            // Keep a reply, which belongs to its email, as a minimised draft
            // when something was written, and let it go when nothing was
            const draft = state.draft;
            if (!draft?.inline || draft.thread === action.thread) return state;
            if (!busy(draft))
                return { ...state, draft: undefined, invalid: false };
            return { ...state, draft: docked(draft), window: "small" };
        }
        case "invalid":
            return { ...state, invalid: action.invalid };
        case "drop":
            return { ...state, draft: undefined, invalid: false };
        case "restore":
            return action.state;
    }
}
