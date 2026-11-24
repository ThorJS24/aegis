/** Which parts of the screen hold edits that have not been saved. One registry, so closing the tab and following a link both ask. */
const open = new Set<symbol>();
export const setDirty = (key: symbol, on: boolean) => { if (on) open.add(key); else open.delete(key); };
export const hasUnsaved = () => open.size > 0;
/** Forget everything: used when the person has chosen to leave, so the page being left does not ask a second time. */
export const clearAll = () => open.clear();
