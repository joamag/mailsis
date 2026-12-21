import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { HintBar } from "./HintBar";

describe("HintBar", () => {
    it("tells each key with what it does", () => {
        render(
            <HintBar
                label="Keys"
                hints={[
                    ["J", "next"],
                    ["Esc", "list"],
                ]}
            />,
        );

        const bar = screen.getByLabelText("Keys");
        expect(bar).toHaveTextContent("Jnext");
        expect(bar).toHaveTextContent("Esclist");
        expect(bar.querySelectorAll("kbd")).toHaveLength(2);
    });
});
