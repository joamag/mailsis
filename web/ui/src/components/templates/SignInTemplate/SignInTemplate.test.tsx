import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SignInTemplate } from "./SignInTemplate";

describe("SignInTemplate", () => {
    it("lays out the balloon and the form, as the main part of the page", () => {
        render(
            <SignInTemplate
                balloon={<span>Balloon</span>}
                form={<form aria-label="Sign in" />}
            />,
        );

        const main = screen.getByRole("main");
        expect(main).toHaveTextContent("Balloon");
        expect(
            screen.getByRole("form", { name: "Sign in" }),
        ).toBeInTheDocument();
    });
});
