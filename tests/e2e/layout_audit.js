// The page audit: run in the browser on any page, returns a list of layout problems (spill-outs, overlaps, clipped text, sideways scroll, unfitted canvases).
// Used by tests/e2e/e2e_ui.py (layout suite) in CI; edit it here, not in the Python file.
() => {
  const vw = window.innerWidth, out = [];
  const desc = (e) => e.tagName.toLowerCase() + (e.id ? '#' + e.id : '') + '.' + String(typeof e.className === 'string' ? e.className : '').split(/\s+/).filter(Boolean).slice(0, 3).join('.') + ' "' + (e.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 28) + '"';
  const skip = (e) => e.closest('.react-flow, svg, [role="dialog"], [data-sonner-toaster], .sr-only, [aria-hidden="true"], .skeleton, .term, [cmdk-root]');
  const vis = (e) => { const s = getComputedStyle(e), r = e.getBoundingClientRect(); return s.visibility !== 'hidden' && s.display !== 'none' && r.width > 0 && r.height > 0; };
  const over = document.documentElement.scrollWidth - vw;
  if (over > 1) out.push('page scrolls sideways by ' + over + 'px');
  const all = [...document.querySelectorAll('main *, aside *, header *')].filter((e) => vis(e) && !skip(e));
  const clippedAncestor = (e) => { for (let p = e.parentElement; p; p = p.parentElement) { const o = getComputedStyle(p).overflowX; if (o !== 'visible') return p; } return null; };
  for (const e of all) {
    const s = getComputedStyle(e), r = e.getBoundingClientRect();
    const pos = s.position;
    // 1. text or content hard-clipped without an ellipsis
    if ((s.overflowX === 'hidden' || s.overflowX === 'clip') && e.scrollWidth > e.clientWidth + 2 && s.textOverflow !== 'ellipsis' && e.children.length === 0 && (e.textContent || '').trim()) out.push('text cut off: ' + desc(e));
    // 2. a child poking out of its own box (boxes only: ones with a border or background)
    if (s.overflowX === 'visible' && s.display !== 'inline' && s.display !== 'contents' && pos !== 'fixed') {
      const boxed = parseFloat(s.borderTopWidth) > 0 || (s.backgroundColor !== 'rgba(0, 0, 0, 0)' && s.backgroundColor !== 'transparent');
      if (boxed) for (const c of e.children) { const cs = getComputedStyle(c); if (cs.position === 'absolute' || cs.position === 'fixed' || !vis(c) || c.closest('svg')) continue; const cr = c.getBoundingClientRect(); if (cr.right > r.right + 2 && cr.width > 4) { out.push('content spills out of its box: ' + desc(e) + '  <-  ' + desc(c) + ' (+' + Math.round(cr.right - r.right) + 'px)'); break; } }
    }
    // 3. siblings overlapping inside a flex or grid row
    if ((s.display === 'flex' || s.display === 'grid' || s.display === 'inline-flex') && e.children.length > 1) {
      const kids = [...e.children].filter((c) => vis(c) && getComputedStyle(c).position !== 'absolute' && getComputedStyle(c).position !== 'fixed' && !c.closest('svg'));
      outer: for (let i = 0; i < kids.length; i++) for (let j = i + 1; j < kids.length; j++) {
        const a = kids[i].getBoundingClientRect(), b = kids[j].getBoundingClientRect();
        const w = Math.min(a.right, b.right) - Math.max(a.left, b.left), h = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
        if (w > 3 && h > 3) { out.push('items overlap: ' + desc(kids[i]) + '  x  ' + desc(kids[j])); break outer; }
      }
    }
    // 4. a control or text starting outside the screen on the left, or running beyond the right edge while not inside a scroller
    if (!clippedAncestor(e) && pos !== 'fixed' && r.right > vw + 2 && r.width < vw) out.push('runs past the right edge: ' + desc(e) + ' (+' + Math.round(r.right - vw) + 'px)');
  }
  // 5. compact controls and badges whose text does not fit inside their fixed-height box (the label wrapped or spilled)
  for (const e of document.querySelectorAll('main button, main [role="tab"], main span, main a')) {
    if (!vis(e) || skip(e)) continue;
    const s = getComputedStyle(e);
    if (!/^h-|h-\d/.test(String(e.className)) && !/h-\[/.test(String(e.className))) continue;
    if (e.scrollHeight > e.clientHeight + 2 && (e.textContent || '').trim().length > 0 && s.overflowY === 'visible') out.push('text taller than its fixed-height control: ' + desc(e));
  }
  // 6. React Flow canvases: every node inside the canvas, and the canvas not collapsed
  document.querySelectorAll('.react-flow').forEach((rf) => {
    const cr = rf.getBoundingClientRect();
    if (cr.height < 40 || cr.width < 40) { out.push('canvas collapsed: ' + Math.round(cr.width) + 'x' + Math.round(cr.height)); return; }
    const nodes = [...rf.querySelectorAll('.react-flow__node')].filter((n) => !n.classList.contains('react-flow__node-domain'));
    const cut = nodes.filter((n) => { const b = n.getBoundingClientRect(); return b.left < cr.left - 2 || b.top < cr.top - 2 || b.right > cr.right + 2 || b.bottom > cr.bottom + 2; });
    if (nodes.length && cut.length) out.push('canvas: ' + cut.length + ' of ' + nodes.length + ' nodes cut off by the edge of the canvas (not fitted)');
    const tiny = nodes.length && nodes.every((n) => n.getBoundingClientRect().width < 40);
    if (tiny) out.push('canvas: nodes are unreadably small');
    if (nodes.length > 2) { const L = Math.min(...nodes.map((n) => n.getBoundingClientRect().left)), R = Math.max(...nodes.map((n) => n.getBoundingClientRect().right)), T = Math.min(...nodes.map((n) => n.getBoundingClientRect().top)), B = Math.max(...nodes.map((n) => n.getBoundingClientRect().bottom)); const fw = (R - L) / cr.width, fh = (B - T) / cr.height; if (Math.max(fw, fh) < 0.6) out.push('canvas: content fills only ' + Math.round(Math.max(fw, fh) * 100) + '% of the canvas (needs refitting)'); }
  });
  return [...new Set(out)];
}
