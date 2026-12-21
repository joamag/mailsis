import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Chip } from "./Chip";
import styles from "./Chip.module.css";

describe("Chip", () => {
    it("says where something stands, plain unless told otherwise", () => {
        const { container } = render(<Chip label="Sending" />);

        expect(container.firstChild).toHaveTextContent("Sending");
        expect(container.firstChild).toHaveClass(styles.plain);
    });

    it.each(["wait", "bad"] as const)("takes the colour of %s", (tone) => {
        const { container } = render(<Chip label="Trying again" tone={tone} />);

        expect(container.firstChild).toHaveClass(styles[tone]);
    });
});
