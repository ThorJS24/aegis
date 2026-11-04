import { useNodesInitialized, useReactFlow, useStore } from "@xyflow/react";
import { useEffect, useRef } from "react";

/**
 * Keeps a React Flow canvas fitted. The `fitView` prop only runs once, at first render, so a canvas that is later resized
 * (window, sidebar, a panel opening above it) or whose nodes change is left cropped or floating in empty space.
 * Render this inside <ReactFlow>. It re-fits after the nodes are measured, whenever the canvas changes size, and whenever `deps`
 * changes (a different topology), but not after the person has panned or zoomed themselves, until `deps` changes again.
 */
export function AutoFit({ deps = "", padding = 0.1, minZoom = 0.05, maxZoom = 1.4 }: { deps?: string; padding?: number; minZoom?: number; maxZoom?: number }) {
  const { fitView } = useReactFlow();
  const ready = useNodesInitialized();
  const size = useStore((s) => `${Math.round(s.width)}x${Math.round(s.height)}`);
  const dom = useStore((s) => s.domNode);
  const touched = useRef(false);
  const lastDeps = useRef<string | null>(null);
  const collapsed = useRef(false);

  // A person's own pan or zoom wins over automatic fitting.
  useEffect(() => {
    if (!dom) return;
    // The pane element also contains the nodes, so a click on a device or a link must not count as the person moving the view.
    const mark = (e: Event) => {
      const t = e.target as HTMLElement | null;
      if (!t?.closest) return;
      if (e.type === "wheel" || (t.closest(".react-flow__pane, .react-flow__controls, .react-flow__minimap") && !t.closest(".react-flow__node, .react-flow__edge, .react-flow__edgelabel-renderer"))) touched.current = true;
    };
    dom.addEventListener("wheel", mark, { passive: true });
    dom.addEventListener("pointerdown", mark, { passive: true });
    return () => { dom.removeEventListener("wheel", mark); dom.removeEventListener("pointerdown", mark); };
  }, [dom]);

  useEffect(() => {
    if (!ready) return;
    if (size.startsWith("0x") || size.endsWith("x0")) { collapsed.current = true; return; } // hidden or collapsed: nothing to fit into
    const changed = lastDeps.current !== deps || collapsed.current; // a canvas that comes back from hidden is fitted afresh
    collapsed.current = false;
    if (changed) touched.current = false;
    if (!changed && touched.current) return;
    lastDeps.current = deps;
    const t = window.setTimeout(() => window.requestAnimationFrame(() => { void fitView({ padding, minZoom, maxZoom, duration: 0 }); }), 60);
    return () => window.clearTimeout(t);
  }, [ready, size, deps, fitView, padding, minZoom, maxZoom]);
  return null;
}
