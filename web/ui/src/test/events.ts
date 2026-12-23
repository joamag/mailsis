/**
 * Stands in for the EventSource of the browser, which jsdom lacks: it keeps
 * what listens to it, and a test tells it what the server pushes.
 */
export class FakeEventSource {
    static readonly CLOSED = 2;
    static sources: FakeEventSource[] = [];

    readonly url: string;
    readonly listeners: Record<string, (() => void)[]> = {};
    closed = false;
    readyState = 1;

    constructor(url: string) {
        this.url = url;
        FakeEventSource.sources.push(this);
    }

    addEventListener(type: string, listener: () => void) {
        (this.listeners[type] ??= []).push(listener);
    }

    close() {
        this.closed = true;
    }

    /**
     * Pushes an event of the server.
     */
    emit(type: string) {
        this.listeners[type]?.forEach((listener) => listener());
    }

    /**
     * Loses the connection, which the browser makes again by itself, or
     * closes it for good, as an answer other than 200 does.
     */
    fail(forGood: boolean) {
        this.readyState = forGood ? FakeEventSource.CLOSED : 0;
        this.emit("error");
    }
}
