import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { SessionProvider } from "./state/SessionProvider";
import { applyTheme, loadTheme } from "./state/theme";
import "./styles/global.css";

// The chosen theme shows from the first frame, before the app is drawn.
applyTheme(loadTheme());

createRoot(document.getElementById("root")!).render(
    <StrictMode>
        <SessionProvider>
            <App />
        </SessionProvider>
    </StrictMode>,
);
