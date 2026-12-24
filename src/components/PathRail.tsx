// ---------------------------------------------------------------------------
// PathRail — the page-level JSON-path column, ROW-ALIGNED to the detail panel.
//
// The signature feature of this tool is that every displayed value is traceable
// to the OCSF JSON path it came from. Instead of printing the path inline, the
// panel plants a hidden marker (<span class="ocsf-path-marker" data-ocsf-path>)
// next to each value. This component:
//   1. measures each marker's vertical position inside the panel, and
//   2. renders the corresponding path at the SAME vertical position in its own
//      right-hand column.
// So each path lines up horizontally with the value it describes — read across
// the row and you see the correspondence. No label is shown; the alignment IS
// the label.
//
// Measurement-based placement is what lets this work where a CSS grid cannot:
// paths that live inside Cloudscape <Table>/<ExpandableSection> DOM (which a
// shared grid can't reach through) are positioned by their measured Y just like
// any other. The panel and this rail must live in the SAME scroll container
// (see .ocsf-split), so scrolling moves both together and the alignment holds.
//
// When several values sit at nearly the same Y (e.g. the cells of one table
// row — inherently many paths for one row), a greedy layout keeps each path as
// close to its target Y as possible while preventing overlap.
// ---------------------------------------------------------------------------

import { useLayoutEffect, useRef, useState } from "react";
import type * as React from "react";

import "@/components/PathRail.css";

export interface PathRailProps {
  /** Ref to the panel wrapper the rail measures markers inside. */
  panelRef: React.RefObject<HTMLElement | null>;
  /** Changes when the whole panel is replaced (new sample), forcing re-measure. */
  resetKey?: string | number;
}

interface PlacedEntry {
  path: string;
  label: string | null;
  marker: HTMLElement;
  /** The value's measured Y (px from panel top) — the ideal position. */
  target: number;
  /** Where the path is actually drawn (px from rail top) after de-overlap. */
  top: number;
}

/** Vertical breathing room between two stacked path entries. */
const GAP = 4;

/**
 * Resolve overlaps greedily: each entry sits at its target Y, or just below the
 * previous entry's BOTTOM (target-top + its measured height + a gap) when the
 * target would collide. `heights[i]` is the rendered height of entry i — so a
 * wrapped (multi-line) entry pushes the next one down by its full height, which
 * a fixed gap could not do.
 */
function resolveTops(targets: number[], heights: number[]): number[] {
  const tops: number[] = [];
  let cursor = -Infinity;
  for (let i = 0; i < targets.length; i++) {
    const top = Math.max(targets[i], cursor);
    tops.push(top);
    cursor = top + (heights[i] ?? 16) + GAP;
  }
  return tops;
}

export function PathRail({ panelRef, resetKey }: PathRailProps): React.JSX.Element {
  const railRef = useRef<HTMLDivElement | null>(null);
  const entryRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const highlightRef = useRef<HTMLElement | null>(null);
  const [entries, setEntries] = useState<PlacedEntry[]>([]);
  const [railHeight, setRailHeight] = useState(0);

  function clearHighlight(): void {
    highlightRef.current?.classList.remove("ocsf-path-highlight");
    highlightRef.current = null;
  }
  function highlight(marker: HTMLElement, scroll = false): void {
    clearHighlight();
    const target = marker.closest<HTMLElement>(".ocsf-kv__value, .ocsf-kv__span, td") ?? marker.parentElement;
    if (!target) return;
    highlightRef.current = target;
    target.classList.add("ocsf-path-highlight");
    if (scroll) target.scrollIntoView({ block: "center", inline: "nearest" });
  }

  useLayoutEffect(() => {
    const panel = panelRef.current;
    if (!panel) {
      setEntries([]);
      return;
    }

    let disposed = false;
    let raf = 0;
    const timers: number[] = [];

    const runMeasure = (): void => {
      if (!railRef.current?.getClientRects().length) {
        setEntries((prev) => prev.length ? [] : prev);
        setRailHeight(0);
        return;
      }
      // Measure marker positions relative to the panel's own top. Because the
      // rail and panel are flex siblings sharing a top origin (.ocsf-split with
      // align-items: flex-start), a panel-relative Y is also the rail-relative Y.
      const panelTop = panel.getBoundingClientRect().top;
      const markers = Array.from(
        panel.querySelectorAll<HTMLElement>(".ocsf-path-marker"),
      );
      const raw = markers
        .filter((el) => {
          // A marker inside a COLLAPSED ExpandableSection (display: none) has no
          // layout box — getClientRects() is empty and its rect reads all zeros.
          // Including it would pin its path at top:0 in the rail, where it would
          // stay put while the page scrolls (the "sticky" cluster). Only measure
          // markers that are actually rendered.
          return el.getClientRects().length > 0;
        })
        .map((el) => ({
          path: el.getAttribute("data-ocsf-path") ?? "",
          marker: el,
          label: el.getAttribute("data-ocsf-label"),
          target: el.getBoundingClientRect().top - panelTop,
        }))
        .filter((e) => e.path.length > 0 && e.target >= 0)
        .sort((a, b) => a.target - b.target);

      // First pass uses the CURRENTLY rendered entry heights (or a one-line
      // default) so a wrapped entry already reserves roughly the right space; a
      // second pass (the layout effect below) corrects with exact heights once
      // these entries render.
      const heights = raw.map(
        (_e, i) => entryRefs.current[i]?.getBoundingClientRect().height ?? 16,
      );
      const tops = resolveTops(
        raw.map((e) => e.target),
        heights,
      );
      const next = raw.map((e, i) => ({ ...e, top: tops[i] }));
      setEntries((prev) => prev.length === next.length && prev.every((entry, i) =>
        entry.marker === next[i].marker && entry.path === next[i].path &&
        entry.label === next[i].label &&
        Math.abs(entry.target - next[i].target) < 0.5 &&
        Math.abs(entry.top - next[i].top) < 0.5
      ) ? prev : next);
    };

    const measure = (): void => {
      if (disposed) return;
      cancelAnimationFrame(raf);
      raf = requestAnimationFrame(runMeasure);
    };

    // Initial measure, plus settle re-measures: AppLayout positions its content
    // asynchronously, so the panel's top can shift for a few hundred ms after
    // mount. Re-measuring on a short schedule catches the settled layout without
    // depending on a single (possibly transient) observer fire.
    measure();
    for (const delay of [120, 300, 600]) {
      timers.push(window.setTimeout(measure, delay));
    }

    const resizeObserver = new ResizeObserver(measure);
    resizeObserver.observe(panel);
    const mutationObserver = new MutationObserver(measure);
    mutationObserver.observe(panel, {
      childList: true,
      subtree: true,
      attributes: true,
      characterData: true,
    });
    window.addEventListener("resize", measure);
    // A font load can change line wrapping without an immediate panel mutation.
    void document.fonts?.ready.then(() => { if (panel.isConnected) measure(); });

    return () => {
      disposed = true;
      cancelAnimationFrame(raf);
      for (const t of timers) {
        window.clearTimeout(t);
      }
      resizeObserver.disconnect();
      mutationObserver.disconnect();
      window.removeEventListener("resize", measure);
      clearHighlight();
    };
  }, [panelRef, resetKey]);

  // Second pass: after the entries render, re-resolve overlaps using each
  // entry's EXACT measured height, so a path that wrapped to N lines pushes the
  // next entry down by its full height (not a fixed guess). Only updates state
  // when a top actually changes, so it settles in one extra frame without
  // looping.
  useLayoutEffect(() => {
    if (entries.length === 0) {
      setRailHeight(0);
      return;
    }
    const heights = entries.map(
      (_e, i) => entryRefs.current[i]?.getBoundingClientRect().height ?? 16,
    );
    const tops = resolveTops(
      entries.map((e) => e.target),
      heights,
    );
    const last = tops.length - 1;
    setRailHeight(Math.ceil(tops[last] + heights[last] + GAP));
    const changed = tops.some((t, i) => Math.abs(t - entries[i].top) > 0.5);
    if (changed) {
      setEntries((prev) => prev.map((e, i) => ({ ...e, top: tops[i] })));
    }
  }, [entries]);

  return (
    <div className="ocsf-rail" ref={railRef} role="complementary" aria-label="JSON paths" style={{ minHeight: railHeight }}>
      {entries.map((entry, index) => (
        <button
          type="button"
          className="ocsf-rail__entry"
          title={entry.label ? `${entry.label}: ${entry.path}` : entry.path}
          aria-label={`Locate ${entry.label ? entry.label + ": " : ""}${entry.path}`}
          onMouseEnter={() => highlight(entry.marker)}
          onMouseLeave={clearHighlight}
          onFocus={() => highlight(entry.marker)}
          onBlur={clearHighlight}
          onClick={() => highlight(entry.marker, true)}
          key={`${entry.path}-${String(index)}`}
          ref={(el) => {
            entryRefs.current[index] = el;
          }}
          style={{ top: `${String(Math.round(entry.top))}px` }}
        >
          <code className="ocsf-rail__code">{entry.path}</code>
        </button>
      ))}
    </div>
  );
}

