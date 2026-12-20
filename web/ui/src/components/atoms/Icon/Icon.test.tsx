import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Icon } from "./Icon";
import type { IconName } from "./Icon";
import styles from "./Icon.module.css";

const NAMES: IconName[] = [
    "search",
    "star",
    "archive",
    "later",
    "attachment",
    "reply",
    "replyAll",
    "forward",
    "external",
    "send",
    "close",
    "minimise",
    "maximise",
    "back",
    "inbox",
    "sent",
    "trash",
    "compose",
    "read",
    "unread",
    "menu",
    "list",
    "split",
    "focus",
    "up",
    "down",
    "signOut",
    "theme",
    "file",
    "download",
    "copy",
    "raw",
    "warning",
];

describe("Icon", () => {
    it.each(NAMES)("draws %s as a line", (name) => {
        const { container } = render(<Icon name={name} />);

        const path = container.querySelector("path");
        expect(path?.getAttribute("d")).toBeTruthy();
    });

    it("is hidden from screen readers, as what it stands for is said by its button", () => {
        const { container } = render(<Icon name="search" />);

        const svg = container.querySelector("svg");
        expect(svg).toHaveAttribute("aria-hidden", "true");
        expect(svg).toHaveClass(styles.icon);
    });
});
