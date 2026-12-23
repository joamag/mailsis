// Fill in what the app needs from a browser and jsdom lacks.

// Give jsdom an AnimationEvent, as React decides at load time which animation
// events to listen for, and only picks animationend when the browser has one.
class AnimationEndEvent extends Event {
    readonly animationName: string;

    constructor(type: string, init: AnimationEventInit = {}) {
        super(type, init);
        this.animationName = init.animationName ?? "";
    }
}
Object.assign(window, { AnimationEvent: AnimationEndEvent });
