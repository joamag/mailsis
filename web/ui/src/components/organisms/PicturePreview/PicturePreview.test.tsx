import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { PicturePreview } from "./PicturePreview";

const renderPreview = (onClose = vi.fn()) =>
    render(
        <PicturePreview
            name="lighthouse.png"
            src="/f/1"
            download="/f/1?download=true"
            onClose={onClose}
        />,
    );

describe("PicturePreview", () => {
    it("shows the picture large, named, with the way to download it", () => {
        renderPreview();

        expect(
            screen.getByRole("dialog", { name: "Picture lighthouse.png" }),
        ).toBeInTheDocument();
        expect(
            screen.getByRole("img", { name: "lighthouse.png" }),
        ).toHaveAttribute("src", "/f/1");
        const download = screen.getByRole("link", { name: "Download" });
        expect(download).toHaveAttribute("href", "/f/1?download=true");
        expect(download).toHaveAttribute("download", "lighthouse.png");
    });

    it("gives Close the cursor, and closes with it", () => {
        const onClose = vi.fn();
        renderPreview(onClose);

        const close = screen.getByRole("button", { name: "Close" });
        expect(close).toHaveFocus();
        fireEvent.click(close);

        expect(onClose).toHaveBeenCalledTimes(1);
    });

    it("closes with a click beside the picture", () => {
        const onClose = vi.fn();
        const { container } = renderPreview(onClose);

        fireEvent.click(container.querySelector("[aria-hidden=true]")!);

        expect(onClose).toHaveBeenCalledTimes(1);
    });
});
