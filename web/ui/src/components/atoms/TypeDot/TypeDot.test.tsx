import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { TypeDot } from "./TypeDot";
import styles from "./TypeDot.module.css";

describe("TypeDot", () => {
    it.each(["people", "receipts", "alerts", "reading"] as const)(
        "draws the square of %s, hidden from screen readers",
        (kind) => {
            const { container } = render(<TypeDot kind={kind} />);

            expect(container.firstChild).toHaveClass(styles[kind]);
            expect(container.firstChild).toHaveAttribute("aria-hidden", "true");
        },
    );
});
