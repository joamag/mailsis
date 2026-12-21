import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { FileChip } from "./FileChip";

describe("FileChip", () => {
    it("downloads a file, with its name and size", () => {
        render(<FileChip name="changes.txt" size="4 KB" href="/f/1" />);

        const link = screen.getByRole("link", { name: /changes.txt/ });
        expect(link).toHaveAttribute("href", "/f/1");
        expect(link).toHaveAttribute("download", "changes.txt");
        expect(link).not.toHaveAttribute("target");
        expect(link).toHaveTextContent("4 KB");
    });

    it("opens a file that the browser shows in a new tab", () => {
        render(
            <FileChip name="contract.pdf" size="312 KB" href="/f/0" opens />,
        );

        const link = screen.getByRole("link", { name: /contract.pdf/ });
        expect(link).toHaveAttribute("target", "_blank");
        expect(link).toHaveAttribute("rel", "noopener noreferrer");
        expect(link).not.toHaveAttribute("download");
    });

    it("shows a picture as a thumbnail, which shows it large", () => {
        const onPreview = vi.fn();
        const { container } = render(
            <FileChip
                name="lighthouse.jpg"
                size="1.8 MB"
                href="/f/2"
                thumbnail="/f/2"
                onPreview={onPreview}
            />,
        );

        expect(container.querySelector("img")).toHaveAttribute("src", "/f/2");
        expect(screen.getByText("lighthouse.jpg")).toBeInTheDocument();
        fireEvent.click(screen.getByRole("button", { name: "lighthouse.jpg" }));
        expect(onPreview).toHaveBeenCalledTimes(1);
    });
});
