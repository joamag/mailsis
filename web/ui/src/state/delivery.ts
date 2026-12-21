import type { DeliveryState, DeliveryView } from "../api/types";

/**
 * Where an email stands as a whole: failed when one of its deliveries
 * failed, waiting while one waits or is on its way, and delivered once all are.
 */
export function summaryOf(deliveries: DeliveryView[]): DeliveryState {
    const any = (state: DeliveryState) =>
        deliveries.some((each) => each.state === state);
    if (any("failed")) return "failed";
    if (any("retrying")) return "retrying";
    if (any("sending")) return "sending";
    return "delivered";
}

/**
 * The tone a state is told in: red for what failed, yellow for what waits.
 */
export const toneOf = (state: DeliveryState) =>
    state === "failed" ? "bad" : state === "retrying" ? "wait" : "plain";
