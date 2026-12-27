import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";

export interface SegmentOption<T extends string> {
  id: T;
  label: string;
}

interface PillGeometry {
  left: number;
  right: number;
  direction: "right" | "left" | "none";
  ready: boolean;
}

export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
  idPrefix = "tab",
  mono = false,
  showAccentUnderline = true,
  className = "",
}: {
  options: readonly SegmentOption<T>[];
  value: T;
  onChange: (id: T) => void;
  ariaLabel: string;
  idPrefix?: string;
  mono?: boolean;
  showAccentUnderline?: boolean;
  className?: string;
}) {
  const listRef = useRef<HTMLDivElement | null>(null);
  const btnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const lastValueRef = useRef<T>(value);
  const [pill, setPill] = useState<PillGeometry>({
    left: 0,
    right: 0,
    direction: "none",
    ready: false,
  });

  const measure = useCallback(
    (animateDirection: boolean) => {
      const list = listRef.current;
      const active = btnRefs.current[value];
      if (!list || !active || list.clientWidth === 0 || active.offsetWidth === 0) return;
      const nextLeft = active.offsetLeft;
      // Anchor right edge against the padding box (clientWidth), not scrollWidth,
      // so the thumb tracks the active tab accurately even when horizontally scrolled.
      const nextRight = list.clientWidth - (active.offsetLeft + active.offsetWidth);

      setPill((prev) => {
        if (!animateDirection || !prev.ready) {
          return { left: nextLeft, right: nextRight, direction: "none", ready: prev.ready };
        }
        const dir: "right" | "left" | "none" =
          nextLeft > prev.left + 1 ? "right" : nextLeft < prev.left - 1 ? "left" : "none";
        return { left: nextLeft, right: nextRight, direction: dir, ready: true };
      });
    },
    [value]
  );

  useLayoutEffect(() => {
    const changed = lastValueRef.current !== value;
    lastValueRef.current = value;
    measure(changed);
    const list = listRef.current;
    const active = btnRefs.current[value];
    if (changed && list && active && list.scrollWidth > list.clientWidth) {
      const pad = 12;
      if (active.offsetLeft - pad < list.scrollLeft) {
        list.scrollTo({ left: Math.max(0, active.offsetLeft - pad), behavior: "smooth" });
      } else if (active.offsetLeft + active.offsetWidth + pad > list.scrollLeft + list.clientWidth) {
        list.scrollTo({
          left: active.offsetLeft + active.offsetWidth + pad - list.clientWidth,
          behavior: "smooth",
        });
      }
    }
    const raf = requestAnimationFrame(() => {
      setPill((prev) => (prev.ready ? prev : { ...prev, ready: true }));
    });
    return () => cancelAnimationFrame(raf);
  }, [measure, value, options]);

  useEffect(() => {
    const list = listRef.current;
    if (!list) return;
    const ro = new ResizeObserver(() => measure(false));
    ro.observe(list);
    for (const opt of options) {
      const el = btnRefs.current[opt.id];
      if (el) ro.observe(el);
    }
    let cancelled = false;
    const onFonts = () => {
      if (!cancelled) measure(false);
    };
    const fonts = typeof document !== "undefined" ? document.fonts : undefined;
    if (fonts) {
      void fonts.ready.then(onFonts);
      fonts.addEventListener?.("loadingdone", onFonts);
    }
    return () => {
      cancelled = true;
      ro.disconnect();
      fonts?.removeEventListener?.("loadingdone", onFonts);
    };
  }, [measure, options]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const idx = options.findIndex((o) => o.id === value);
    if (idx < 0) return;
    let next = idx;
    if (e.key === "ArrowRight") next = (idx + 1) % options.length;
    else if (e.key === "ArrowLeft") next = (idx - 1 + options.length) % options.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = options.length - 1;
    else return;
    e.preventDefault();
    const target = options[next];
    onChange(target.id);
    btnRefs.current[target.id]?.focus();
  };

  return (
    <div
      ref={listRef}
      role="tablist"
      aria-label={ariaLabel}
      onKeyDown={handleKeyDown}
      className={`apple-segmented ${className}`}
    >
      {/* Elastic stretch-and-settle liquid pill thumb */}
      <span
        aria-hidden="true"
        data-dir={pill.direction}
        className={`apple-segment-thumb ${pill.ready ? "is-ready" : ""} ${
          showAccentUnderline ? "has-underline" : ""
        }`}
        style={{
          left: pill.left,
          right: pill.right,
          opacity: pill.ready ? 1 : 0,
        }}
      />
      {options.map((opt) => {
        const active = opt.id === value;
        return (
          <button
            key={opt.id}
            ref={(el) => {
              btnRefs.current[opt.id] = el;
            }}
            id={`${idPrefix}-${opt.id}`}
            role="tab"
            type="button"
            tabIndex={active ? 0 : -1}
            aria-selected={active}
            onClick={() => onChange(opt.id)}
            className={`apple-segment ${mono ? "font-mono-tab text-[12px]" : ""}`}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}
