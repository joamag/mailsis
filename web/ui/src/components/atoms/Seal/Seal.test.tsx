import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Seal } from "./Seal";
import styles from "./Seal.module.css";

describe("Seal", () => {
    it("says the check and how it went, in green when it passed", () => {
        const { container } = render(
            <Seal name="SPF" passed result="passed" />,
        );

        expect(container.firstChild).toHaveTextContent("SPFpassed");
        expect(container.firstChild).toHaveClass(styles.passed);
    });

    it("is red when the check failed", () => {
        const { container } = render(
            <Seal name="DKIM" passed={false} result="failed" />,
        );

        expect(container.firstChild).toHaveClass(styles.failed);
    });
});
