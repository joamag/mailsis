import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { useTitle } from "./title";

function Titled({ name }: { name?: string }) {
    useTitle(name);
    return null;
}

describe("useTitle", () => {
    it("names the window after what is on screen", () => {
        const { rerender } = render(<Titled name="Inbox" />);

        expect(document.title).toBe("Inbox · Mailsis");

        rerender(<Titled />);

        expect(document.title).toBe("Mailsis");
    });
});
