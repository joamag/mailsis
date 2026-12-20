import { describe, expect, it, vi } from "vitest";
import { calm } from "./motion";

describe("calm", () => {
    it("tells whether less motion was asked for", () => {
        vi.stubGlobal("matchMedia", (query: string) => ({
            matches: query === "(prefers-reduced-motion: reduce)",
        }));

        expect(calm()).toBe(true);
    });

    it("is not calm in a browser that can't tell", () => {
        vi.stubGlobal("matchMedia", undefined);

        expect(calm()).toBe(false);
    });
});
