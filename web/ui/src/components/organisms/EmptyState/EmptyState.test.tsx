import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import balloonStyles from "../../atoms/Balloon/Balloon.module.css";
import { EmptyState } from "./EmptyState";

describe("EmptyState", () => {
    it("says why there is nothing, with the balloon asleep", () => {
        const { container } = render(
            <EmptyState
                title="All clear"
                text="Nothing left here, so the balloon is taking a nap."
            />,
        );

        expect(
            screen.getByRole("heading", { name: "All clear" }),
        ).toBeInTheDocument();
        expect(
            screen.getByText(
                "Nothing left here, so the balloon is taking a nap.",
            ),
        ).toBeInTheDocument();
        expect(container.querySelector("svg")).toHaveClass(
            balloonStyles.asleep,
        );
    });

    it("keeps the balloon awake for a search with no results", () => {
        const { container } = render(
            <EmptyState
                title="No results"
                text="Nothing matches."
                asleep={false}
            />,
        );

        expect(container.querySelector("svg")).toHaveClass(balloonStyles.rest);
    });
});
