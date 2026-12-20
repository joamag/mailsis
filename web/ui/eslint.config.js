import js from "@eslint/js";
import prettier from "eslint-config-prettier";
import reactHooks from "eslint-plugin-react-hooks";
import { defineConfig, globalIgnores } from "eslint/config";
import tseslint from "typescript-eslint";

/**
 * Keeps an atomic level from importing the folders it must not depend on,
 * so imports only point downwards and app state stays out of the lower levels.
 */
const restrict = (level, folders) => ({
    files: [`src/components/${level}/**`],
    rules: {
        "no-restricted-imports": [
            "error",
            {
                patterns: [
                    {
                        regex: `/(${folders.join("|")})/`,
                        message: `${level} must not import from ${folders.join(", ")}.`,
                    },
                ],
            },
        ],
    },
});

export default defineConfig(
    globalIgnores(["dist", "coverage", "storybook-static"]),
    js.configs.recommended,
    tseslint.configs.recommended,
    reactHooks.configs.flat.recommended,
    restrict("atoms", [
        "molecules",
        "organisms",
        "templates",
        "pages",
        "state",
        "api",
    ]),
    restrict("molecules", ["organisms", "templates", "pages", "state", "api"]),
    restrict("organisms", ["templates", "pages"]),
    restrict("templates", ["pages", "state", "api"]),
    prettier,
);
