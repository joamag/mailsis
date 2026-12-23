import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ViewSwitch } from "./ViewSwitch";

const LABELS = { list: "List", split: "Split", focus: "Focus" };
const KEYS = { list: "1", split: "2", focus: "3" };

describe("ViewSwitch", () => {
    it("is a group of the three views, with the chosen one pressed", () => {
        render(
            <ViewSwitch
                view="split"
                labels={LABELS}
                keys={KEYS}
                groupLabel="View"
                onChange={() => {}}
            />,
        );

        expect(screen.getByRole("group", { name: "View" })).toBeInTheDocument();
        expect(screen.getByRole("button", { name: "Split" })).toHaveAttribute(
            "aria-pressed",
            "true",
        );
        expect(screen.getByRole("button", { name: "List" })).toHaveAttribute(
            "aria-pressed",
            "false",
        );
        expect(screen.getByRole("button", { name: "Focus" })).toHaveAttribute(
            "title",
            "Focus, key 3",
        );
    });

    it("chooses a view", () => {
        const onChange = vi.fn();
        render(
            <ViewSwitch
                view="split"
                labels={LABELS}
                keys={KEYS}
                groupLabel="View"
                onChange={onChange}
            />,
        );

        fireEvent.click(screen.getByRole("button", { name: "Focus" }));

        expect(onChange).toHaveBeenCalledWith("focus");
    });

    it("leaves Split out on phones", () => {
        render(
            <ViewSwitch
                view="list"
                labels={LABELS}
                keys={KEYS}
                groupLabel="View"
                narrow
                onChange={() => {}}
            />,
        );

        expect(
            screen.queryByRole("button", { name: "Split" }),
        ).not.toBeInTheDocument();
    });

    it("moves its thumb to the chosen view", () => {
        const { container } = render(
            <ViewSwitch
                view="list"
                labels={LABELS}
                keys={KEYS}
                groupLabel="View"
                onChange={() => {}}
            />,
        );

        const thumb = container.querySelector("i") as HTMLElement;
        expect(thumb.style.transform).toBe("translateX(-3px)");
        expect(thumb.style.width).toBe("0px");
    });

    it("names each view, so that it stays over the thumb as the screen moves", () => {
        render(
            <ViewSwitch
                view="split"
                labels={LABELS}
                keys={KEYS}
                groupLabel="View"
                onChange={() => {}}
            />,
        );

        expect(
            screen
                .getAllByRole("button")
                .map((button) => button.style.viewTransitionName),
        ).toEqual(["sw-list", "sw-split", "sw-focus"]);
    });
});
