import { useEffect } from "react";
import { messages } from "../strings/messages";

/**
 * Names the window after what is on screen, which the tab of the browser
 * shows. Without a name it goes by the name of the app alone.
 */
export function useTitle(name?: string) {
    useEffect(() => {
        document.title = messages.title(name);
    }, [name]);
}
