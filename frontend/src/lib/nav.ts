// A navigate function that outlives the page that asked for it: an Undo button on a toast is clicked after the page that created it
// has been unmounted, and a useNavigate() callback from an unmounted page silently does nothing. The layout (always mounted) registers the real one.
let current: (to: string) => void = (to) => { window.location.assign(to); };
export const setNavigator = (fn: (to: string) => void) => { current = fn; };
export const goTo = (to: string) => current(to);
