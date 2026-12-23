const MONTHS = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

const WEEKDAYS = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

const DAY = 24 * 60 * 60 * 1000;

/**
 * Writes the time of day of a time, on the clock where the app runs: "08:05".
 */
const clockOf = (time: number) => {
    const date = new Date(time);
    const hours = String(date.getHours()).padStart(2, "0");
    const minutes = String(date.getMinutes()).padStart(2, "0");
    return `${hours}:${minutes}`;
};

/**
 * Counts the days between the days of two times, on the clock where the app runs.
 */
const daysBetween = (time: number, now: number) => {
    const start = (value: number) => {
        const date = new Date(value);
        date.setHours(12, 0, 0, 0);
        return date.getTime();
    };
    return Math.round((start(now) - start(time)) / DAY);
};

/**
 * Joins names as they are said: "you, Sofia and Ravi".
 */
const and = (names: string[]) =>
    names.length < 2
        ? names.join("")
        : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;

/**
 * Every word of the interface, labels for screen readers included.
 */
export const messages = {
    appName: "Mailsis",
    title: (name?: string) => (name ? `${name} · Mailsis` : "Mailsis"),
    signIn: {
        title: "Sign in",
        intro: "Use the same address and password as in your mail app.",
        address: "Email address",
        addressHint: "nora@example.com",
        password: "Password",
        show: "Show",
        hide: "Hide",
        showLabel: "Show the password",
        hideLabel: "Hide the password",
        submit: "Sign in",
        errors: {
            address: "Enter your full email address, such as nora@example.com.",
            password: "Enter your password.",
            wrong: "That address and password don't match. Try again.",
            throttled:
                "Too many tries with this address. Wait a few minutes and try again.",
            offline:
                "Mailsis can't be reached. Check your connection and try again.",
        },
    },
    mail: {
        folders: {
            inbox: "Inbox",
            later: "Later",
            sent: "Sent",
            archive: "Archive",
            trash: "Trash",
        },
        kinds: {
            people: "People",
            receipts: "Receipts",
            alerts: "Alerts",
            reading: "Reading",
        },
        types: "Types",
        compose: "Compose",
        search: "Search mail",
        sidebar: (shown: boolean) =>
            shown ? "Hide the sidebar" : "Show the sidebar",
        sidebarKey: (shown: boolean) =>
            `${shown ? "Hide" : "Show"} the sidebar, key B`,
        views: {
            label: "View",
            list: "List",
            split: "Split",
            focus: "Focus",
        },
        theme: (dark: boolean) => (dark ? "Light theme" : "Dark theme"),
        signOut: "Sign out",
        list: "Emails",
        reading: "Open email",
        unreadCount: (count: number) => `${count.toLocaleString("en")} unread`,
        all: "All",
        folderLabel: "Folders",
        folderMenu: (folder: string) => `Folders, now in ${folder}`,
        emailsWith: (query: string) => `Emails with "${query}"`,
        clearSearch: "Clear search",
        commandsLabel: "Search and commands",
        find: "Search",
        commandsKey: "Ctrl K",
        /**
         * The keys shown along the bottom in Focus, reading an email or
         * choosing one.
         */
        hints: {
            label: "Keys",
            reading: [
                ["J", "next"],
                ["K", "previous"],
                ["R", "reply"],
                ["E", "archive"],
                ["Esc", "list"],
                ["1", "list view"],
                ["2", "split view"],
            ] as const,
            choosing: [
                ["J", "down"],
                ["K", "up"],
                ["Enter", "open"],
                ["E", "archive"],
                ["C", "compose"],
                ["1", "list view"],
                ["2", "split view"],
            ] as const,
        },
        /**
         * When an email was written, as the list shows it: "17:42" today,
         * "Yesterday", or "18 Dec", with the year when it isn't this one.
         */
        listTime: (time: number, now: number) => {
            const days = daysBetween(time, now);
            if (days <= 0) return clockOf(time);
            if (days === 1) return "Yesterday";
            const date = new Date(time);
            const day = `${date.getDate()} ${MONTHS[date.getMonth()].slice(0, 3)}`;
            return date.getFullYear() === new Date(now).getFullYear()
                ? day
                : `${day} ${date.getFullYear()}`;
        },
        /**
         * When an email was written, as a conversation shows it: "17:42"
         * today, "Yesterday, 18:40", "Friday, 20:15" in the week, or
         * "18 December, 10:14".
         */
        messageTime: (time: number, now: number) => {
            const days = daysBetween(time, now);
            const date = new Date(time);
            if (days <= 0) return clockOf(time);
            if (days === 1) return `Yesterday, ${clockOf(time)}`;
            if (days < 7) return `${WEEKDAYS[date.getDay()]}, ${clockOf(time)}`;
            const day = `${date.getDate()} ${MONTHS[date.getMonth()]}`;
            return date.getFullYear() === new Date(now).getFullYear()
                ? `${day}, ${clockOf(time)}`
                : `${day} ${date.getFullYear()}, ${clockOf(time)}`;
        },
        noSubject: "(no subject)",
        justNow: "Just now",
        earlier: (count: number) =>
            `${count} earlier email${count === 1 ? "" : "s"}`,
        row: (subject: string, from: string, unread: boolean) =>
            `Open ${subject}, from ${from}${unread ? ", unread" : ""}`,
        toolbar: {
            label: "Email actions",
            back: "Back to the list",
            archive: "Archive",
            later: "Read later",
            read: "Mark as read",
            unread: "Mark as unread",
            star: "Star",
            trash: "Delete",
            previous: "Previous email",
            next: "Next email",
            reply: "Reply",
            position: (index: number, total: number) =>
                `${index.toLocaleString("en")} of ${total.toLocaleString("en")}`,
        },
        verified: "Verified sender",
        notVerified: "Not verified",
        failedChecks:
            "This may not be who it says. The sender failed the DKIM and DMARC checks.",
        you: "You",
        to: (names: string[]) => `to ${and(names)}`,
        and,
        pictures: "Pictures from other sites are hidden.",
        showPictures: "Show pictures",
        details: {
            label: "Delivery details",
            title: "How it got here",
            received: "Received",
            /**
             * How an email reached Mailsis: over SMTP, or from the web
             * interface it was written in.
             */
            receivedText: (
                protocol: string,
                port: number | null,
                encrypted: boolean,
            ) => {
                const web = protocol === "Web";
                return [
                    web ? "Web interface" : protocol,
                    port ? `port ${port}` : "",
                    encrypted
                        ? `encrypted with ${web ? "HTTPS" : "STARTTLS"}`
                        : "not encrypted",
                ]
                    .filter(Boolean)
                    .join(", ");
            },
            unknown: "Not recorded",
            checked: "Checked",
            notChecked: "Not checked when it arrived",
            passed: "passed",
            failed: "failed",
            routed: "Routed",
            stored: "Stored",
            raw: "View raw message",
        },
        files: {
            download: "Download",
            size: (bytes: number) =>
                bytes < 1024
                    ? `${bytes} B`
                    : bytes < 1024 * 1024
                      ? `${Math.round(bytes / 1024)} KB`
                      : `${(bytes / 1024 / 1024).toFixed(1)} MB`,
            preview: (name: string) => `Picture ${name}`,
            close: "Close",
        },
        raw: {
            label: "Raw message",
            size: (bytes: number) =>
                `Raw message, ${bytes.toLocaleString("en")} bytes`,
            copy: "Copy",
            copied: "Copied",
            selected: "Selected, press Ctrl or Cmd C",
            close: "Close",
        },
        empty: {
            title: "All clear",
            text: "Nothing left here, so the balloon is taking a nap.",
            nothing: "Nothing here",
            noResults: "No results",
            noMatch: (query: string) => `Nothing matches "${query}".`,
        },
        loading: "Loading",
        archived: "Archived",
        savedForLater: "Saved for later",
        trashed: "Moved to Trash",
        movedToInbox: "Moved to Inbox",
        deleted: "Deleted for good",
        undo: "Undo",
        moveFailed: "The email couldn't be moved. Try again.",
        deleteFailed: "The email couldn't be deleted. Try again.",
        changeFailed: "The change couldn't be saved. Try again.",
        undoFailed: "That couldn't be undone. Try again.",
        unreachable: "Mailsis can't be reached. Check your connection.",
    },
    compose: {
        newMessage: "New message",
        label: "New message",
        to: "To",
        cc: "Cc",
        bcc: "Bcc",
        copies: "Cc and Bcc",
        subject: "Subject",
        body: "Message",
        placeholder: "Write something nice",
        invalid: "Add an address, such as name@example.com",
        send: "Send",
        hint: "Ctrl or Cmd and Enter",
        minimise: "Minimise",
        open: "Open",
        maximise: "Make bigger",
        restore: "Make smaller",
        discard: "Discard",
        attach: "Attach files",
        remove: (name: string) => `Remove ${name}`,
        held: "Send or discard your draft first",
        discarded: "Draft discarded",
        whom: (first: string, more: number) =>
            more > 0 ? `${first} and ${more} more` : first,
        sent: (whom: string) => `Sent to ${whom}`,
        tooLate: "It was sent already, and can't be undone.",
        failed: "The email couldn't be sent. Try again.",
        badAddress: "One of the addresses isn't valid.",
        tooLarge: (name: string) => `${name} is too large to attach.`,
        uploadFailed: (name: string) =>
            `${name} couldn't be attached. Try again.`,
        tooManyFiles:
            "Too many files are waiting to be sent. Send or remove some first.",
        uploading: "Wait for the files to finish attaching",
        filesTooLarge: "The files are too large to send together.",
        fileGone: "A file of this email is gone. Attach it again.",
        notSaved: "The draft couldn't be saved. Trying again.",
    },
    reply: {
        modes: {
            reply: "Reply",
            all: "Reply all",
            forward: "Forward",
        },
        modesLabel: "Reply, reply all or forward",
        replyTo: (names: string[]) => `Reply to ${and(names)}`,
        yours: (mode: "reply" | "all" | "forward", names: string[]) =>
            mode === "forward"
                ? "Your forward, not sent yet"
                : `Your ${mode === "all" ? "reply all" : "reply"} to ${and(names)}, not sent yet`,
        toLine: (names: string[], copies: string[]) =>
            copies.length
                ? `To ${and(names)}, Cc ${and(copies)}`
                : `To ${and(names)}`,
        diverted: (sender: string) =>
            `Replies go to another address than the sender's, ${sender}.`,
        forwardTo: "Who should get it?",
        placeholder: "Write your reply",
        forwardPlaceholder: "Add a note, if you like",
        quote: "The forwarded email",
        pop: "Open in the compose window",
    },
    delivery: {
        states: {
            sending: "Sending",
            delivered: "Delivered",
            retrying: "Trying again",
            failed: "Not delivered",
        },
        title: "How it was sent",
        accepted: "Accepted",
        acceptedText: (address: string) => `From ${address}, signed in`,
        signed: "Signed",
        signedText: (domain: string) => `DKIM, for ${domain}`,
        notSigned: "Not signed",
        waiting: "Waiting for the other server",
        local: "Delivered to a Mailsis user",
        deliveredTo: (host: string, encrypted: boolean) =>
            `To ${host}, ${encrypted ? "encrypted with STARTTLS" : "not encrypted"}`,
        /**
         * When a delivery is tried again, and until when: "Next try in 15
         * minutes, until 25 December.", or that it is being tried once its
         * time came.
         */
        nextTry: (at: number, until: number, now: number) => {
            const minutes = Math.max(1, Math.round((at - now) / 60000));
            const wait =
                minutes < 60
                    ? `${minutes} minute${minutes === 1 ? "" : "s"}`
                    : `${Math.round(minutes / 60)} hour${Math.round(minutes / 60) === 1 ? "" : "s"}`;
            const date = new Date(until);
            const when = at <= now ? "Trying again now" : `Next try in ${wait}`;
            return `${when}, until ${date.getDate()} ${MONTHS[date.getMonth()]}.`;
        },
        editAgain: "Edit and send again",
    },
    commands: {
        placeholder: "Search mail, or type a command",
        label: "Search and commands",
        results: "Commands and emails",
        list: "View as list",
        split: "View as split",
        focus: "View as focus",
        sidebar: "Show or hide the sidebar",
        compose: "Compose a new message",
        reply: "Reply",
        all: "Reply all",
        forward: "Forward",
        archive: "Archive",
        later: "Read later",
        star: "Star",
        raw: "View raw message",
        folder: (folder: string) => `Go to ${folder}`,
        theme: "Switch between light and dark",
        signOut: "Sign out",
        everything: (query: string) => `Show every email with "${query}"`,
        nothing: 'Nothing found. Try "archive" or a name.',
    },
    person: {
        label: (name: string) => `About ${name}`,
        you: "This is you",
        automatic: "Automatic sender",
        first: "First time writing to you",
        wrote: "You wrote to them",
        each: "You write to each other",
        writes: "Writes to you",
        copy: "Copy",
        copied: "Copied",
        sender: "Sender",
        verified: "Verified by SPF, DKIM and DMARC",
        failed: "Failed the DKIM and DMARC checks",
        messages: "Messages",
        counted: (them: number, you: number) =>
            [them && `${them} from them`, you && `${you} from you`]
                .filter(Boolean)
                .join(", "),
        files: "Files",
        received: (count: number) => `${count} received`,
        inbox: "Inbox",
        unread: (count: number) =>
            `${count} unread email${count === 1 ? "" : "s"}`,
        sent: "Sent",
        inSent: (count: number) =>
            `${count} email${count === 1 ? "" : "s"} in the Sent folder`,
        others: "Other emails",
        write: "Write",
        all: "See all emails",
    },
};
