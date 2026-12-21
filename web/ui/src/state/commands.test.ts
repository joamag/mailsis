import { describe, expect, it } from "vitest";
import { FOUND, SHOWN, commandsOf, matching } from "./commands";

describe("commandsOf", () => {
    it("offers every command with its key, and a way to each folder", () => {
        const commands = commandsOf();

        expect(commands[0]).toEqual({
            id: "list",
            label: "View as list",
            key: "1",
        });
        expect(commands.find((command) => command.id === "raw")?.key).toBe("V");
        expect(
            commands
                .filter((command) => command.id.startsWith("folder:"))
                .map((command) => command.label),
        ).toEqual([
            "Go to Inbox",
            "Go to Later",
            "Go to Sent",
            "Go to Archive",
            "Go to Trash",
        ]);
        expect(commands.at(-1)).toEqual({ id: "signOut", label: "Sign out" });
    });
});

describe("matching", () => {
    it("offers the first commands with nothing typed", () => {
        expect(matching(commandsOf(), " ")).toHaveLength(SHOWN);
    });

    it("finds commands by a part of their name, whatever its case", () => {
        expect(
            matching(commandsOf(), "ARCH").map((command) => command.id),
        ).toEqual(["archive", "folder:archive"]);
    });

    it("offers a few of what it finds", () => {
        expect(matching(commandsOf(), "e")).toHaveLength(FOUND);
    });

    it("finds nothing for what no command has", () => {
        expect(matching(commandsOf(), "sea bass")).toEqual([]);
    });
});
