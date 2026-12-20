/**
 * Every word of the interface, labels for screen readers included.
 */
export const messages = {
    appName: "Mailsis",
    title: (name?: string) => (name ? `${name} · Mailsis` : "Mailsis"),
    signIn: {
        title: "Sign in",
        intro: "Use the same address and password as in your mail app.",
        address: "Email address",
        addressHint: "nora@example.com",
        password: "Password",
        show: "Show",
        hide: "Hide",
        showLabel: "Show the password",
        hideLabel: "Hide the password",
        submit: "Sign in",
        errors: {
            address: "Enter your full email address, such as nora@example.com.",
            password: "Enter your password.",
            wrong: "That address and password don't match. Try again.",
            throttled:
                "Too many tries with this address. Wait a few minutes and try again.",
            offline:
                "Mailsis can't be reached. Check your connection and try again.",
        },
    },
};
