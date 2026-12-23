import { describe, expect, it } from "vitest";
import type { DeliveryState, DeliveryView } from "../api/types";
import { summaryOf, toneOf } from "./delivery";

const delivery = (state: DeliveryState): DeliveryView => ({
    recipient: `${state}@example.com`,
    state,
    reason: "",
    next_try: 0,
    give_up: 0,
    host: "",
    encrypted: false,
});

describe("summaryOf", () => {
    it.each([
        [["delivered", "failed", "retrying", "sending"], "failed"],
        [["delivered", "retrying", "sending"], "retrying"],
        [["delivered", "sending"], "sending"],
        [["delivered", "delivered"], "delivered"],
        [[], "delivered"],
    ] as const)("tells %j as %s", (states, state) => {
        expect(summaryOf(states.map(delivery))).toBe(state);
    });
});

describe("toneOf", () => {
    it.each([
        ["failed", "bad"],
        ["retrying", "wait"],
        ["sending", "plain"],
        ["delivered", "plain"],
    ] as const)("tells %s in the tone %s", (state, tone) => {
        expect(toneOf(state)).toBe(tone);
    });
});
