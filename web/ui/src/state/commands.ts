import type { Folder } from "../api/types";
import { messages } from "../strings/messages";
import { FOLDERS } from "./mail";

/**
 * What a command does, by name, or the folder it goes to.
 */
export type CommandId =
    | "list"
    | "split"
    | "focus"
    | "sidebar"
    | "compose"
    | "reply"
    | "all"
    | "forward"
    | "archive"
    | "later"
    | "star"
    | "raw"
    | `folder:${Folder}`
    | "theme"
    | "signOut";

/**
 * A command of the command box, with its key when it has one.
 */
export type Command = {
    id: CommandId;
    label: string;
    key?: string;
};

/**
 * How many commands show with nothing typed, and once something is.
 */
export const SHOWN = 9;
export const FOUND = 5;

/**
 * Every command, in the order they are offered.
 */
export function commandsOf(): Command[] {
    const words = messages.commands;
    return [
        { id: "list", label: words.list, key: "1" },
        { id: "split", label: words.split, key: "2" },
        { id: "focus", label: words.focus, key: "3" },
        { id: "sidebar", label: words.sidebar, key: "B" },
        { id: "compose", label: words.compose, key: "C" },
        { id: "reply", label: words.reply, key: "R" },
        { id: "all", label: words.all, key: "A" },
        { id: "forward", label: words.forward, key: "F" },
        { id: "archive", label: words.archive, key: "E" },
        { id: "later", label: words.later, key: "L" },
        { id: "star", label: words.star, key: "S" },
        { id: "raw", label: words.raw, key: "V" },
        ...FOLDERS.map((folder): Command => ({
            id: `folder:${folder}`,
            label: words.folder(messages.mail.folders[folder]),
        })),
        { id: "theme", label: words.theme },
        { id: "signOut", label: words.signOut },
    ];
}

/**
 * The commands whose name has what is typed, the first few of them.
 */
export function matching(commands: Command[], query: string) {
    const typed = query.trim().toLowerCase();
    return commands
        .filter((command) => command.label.toLowerCase().includes(typed))
        .slice(0, typed ? FOUND : SHOWN);
}
