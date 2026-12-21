import type { Preview } from "@storybook/react-vite";
import "../src/styles/global.css";

const preview: Preview = {
    globalTypes: {
        theme: {
            description: "Theme of the interface",
            toolbar: {
                title: "Theme",
                items: [
                    { value: "light", title: "Light" },
                    { value: "dark", title: "Dark" },
                ],
                dynamicTitle: true,
            },
        },
    },
    initialGlobals: {
        theme: "light",
    },
    decorators: [
        (Story, context) => {
            // Set the theme as a class on the root, as the app does.
            document.documentElement.className = context.globals.theme;
            return <Story />;
        },
    ],
};

export default preview;
