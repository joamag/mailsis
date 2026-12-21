import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { KeyHint } from "./KeyHint";

describe("KeyHint", () => {
    it("writes the key as a key of the keyboard", () => {
        const { container } = render(<KeyHint keys="Ctrl K" />);

        const key = container.querySelector("kbd");
        expect(key).toHaveTextContent("Ctrl K");
    });
});
