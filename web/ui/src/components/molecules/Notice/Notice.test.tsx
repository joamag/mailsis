import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Notice } from "./Notice";
import styles from "./Notice.module.css";

describe("Notice", () => {
    it("says what went wrong, in red, as a note", () => {
        render(<Notice text="This may not be who it says." />);

        const note = screen.getByRole("note");
        expect(note).toHaveTextContent("This may not be who it says.");
        expect(note).toHaveClass(styles.bad);
    });

    it("says what is waiting, in yellow, with what can be done", () => {
        render(
            <Notice
                text="Next try in 15 minutes."
                tone="wait"
                action={<button>Edit</button>}
            />,
        );

        expect(screen.getByRole("note")).toHaveClass(styles.wait);
        expect(
            screen.getByRole("button", { name: "Edit" }),
        ).toBeInTheDocument();
    });
});
