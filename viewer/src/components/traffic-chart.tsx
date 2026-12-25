import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type PointerEvent } from "react";
import { formatBytes, formatClock, formatCount } from "@/lib/format";
import type { Report } from "@/lib/report";
import { mergeBuckets, niceCeiling, type TimedBucket } from "@/lib/threads";

const height = 180;
const series = [
  { key: "tcp", label: "TCP", fill: "fill-tcp", swatch: "bg-tcp" },
  { key: "udp", label: "UDP", fill: "fill-udp", swatch: "bg-udp" },
  { key: "other", label: "Other", fill: "fill-other", swatch: "bg-other" },
] as const;

function useWidth() {
  const element = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(640);
  useEffect(() => {
    if (!element.current || typeof ResizeObserver === "undefined") {
      return;
    }
    const observer = new ResizeObserver(([entry]) => entry && setWidth(entry.contentRect.width));
    observer.observe(element.current);
    return () => observer.disconnect();
  }, []);
  return { element, width };
}

function StackedBar({ bucket, x, width, scale }: { bucket: TimedBucket; x: number; width: number; scale: number }) {
  let top = height;
  return series.map(({ key, fill }) => {
    const size = bucket[key] * scale;
    if (size <= 0) {
      return null;
    }
    const drawn = Math.max(1, size);
    top -= drawn;
    return <rect key={key} x={x} y={top} width={width} height={Math.max(1, drawn - (drawn > 6 ? 2 : 0))} rx={Math.min(1.5, width / 3)} className={fill} />;
  });
}

function BucketTooltip({ bucket, left }: { bucket: TimedBucket; left: number }) {
  return (
    <div
      role="status"
      style={{ left: `clamp(5.5rem, ${left}px, calc(100% - 5.5rem))` }}
      className="pointer-events-none absolute top-0 z-10 w-44 -translate-x-1/2 rounded-lg border border-line bg-surface p-3 text-xs shadow-lg"
    >
      <p className="mb-2 font-medium tabular-nums">
        {formatClock(bucket.startUs)} to {formatClock(bucket.endUs)}
      </p>
      {series.map(({ key, label, swatch }) => (
        <p key={key} className="flex items-center gap-2 text-muted">
          <span className={`size-2 rounded-xs ${swatch}`} aria-hidden />
          {label}
          <span className="ml-auto text-ink tabular-nums">{formatBytes(bucket[key])}</span>
        </p>
      ))}
      <p className="mt-1 text-muted">{formatCount(bucket.packets)} packets</p>
    </div>
  );
}

export function TrafficChart({ report }: { report: Report }) {
  const { element, width } = useWidth();
  const [selected, setSelected] = useState<number | null>(null);
  const buckets = useMemo(() => mergeBuckets(report.timeline, Math.floor(width / 6)), [report, width]);
  const peak = Math.max(0, ...buckets.map((bucket) => bucket.tcp + bucket.udp + bucket.other));
  const ceiling = niceCeiling(peak);
  const slot = width / Math.max(1, buckets.length);
  const barWidth = Math.min(24, Math.max(1, slot - 2));
  const active = selected === null ? undefined : buckets[selected];

  function follow(event: PointerEvent<SVGSVGElement>) {
    const box = event.currentTarget.getBoundingClientRect();
    const index = Math.floor(((event.clientX - box.left) / box.width) * buckets.length);
    setSelected(Math.min(buckets.length - 1, Math.max(0, index)));
  }

  function step(event: KeyboardEvent) {
    const change = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
    if (change !== undefined) {
      event.preventDefault();
      setSelected((current) => Math.min(buckets.length - 1, Math.max(0, (current ?? -1) + change)));
    } else if (event.key === "Escape") {
      setSelected(null);
    }
  }

  return (
    <figure>
      <figcaption className="mb-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-muted">
        {series.map(({ key, label, swatch }) => (
          <span key={key} className="inline-flex items-center gap-1.5">
            <span className={`size-2.5 rounded-xs ${swatch}`} aria-hidden />
            {label}
          </span>
        ))}
        <span className="ml-auto tabular-nums">Top line {formatBytes(ceiling)}</span>
      </figcaption>
      <div ref={element} className="relative">
        <svg
          width="100%"
          height={height}
          tabIndex={0}
          role="img"
          aria-label="Bytes on the wire over time. Use the left and right arrow keys to read each interval."
          onPointerMove={follow}
          onPointerDown={follow}
          onPointerLeave={() => setSelected(null)}
          onBlur={() => setSelected(null)}
          onKeyDown={step}
          className="block touch-pan-y rounded-sm"
        >
          {[0, 0.5, 1].map((share) => (
            <line key={share} x1={0} x2="100%" y1={height * share + (share === 0 ? 0.5 : -0.5)} y2={height * share + (share === 0 ? 0.5 : -0.5)} className="stroke-line" />
          ))}
          {active && <rect x={(selected ?? 0) * slot} y={0} width={slot} height={height} className="fill-raised" />}
          {buckets.map((bucket, index) => (
            <StackedBar key={bucket.startUs} bucket={bucket} x={index * slot + (slot - barWidth) / 2} width={barWidth} scale={height / ceiling} />
          ))}
        </svg>
        {active && <BucketTooltip bucket={active} left={((selected ?? 0) + 0.5) * slot} />}
      </div>
    </figure>
  );
}

export function TrafficTable({ report }: { report: Report }) {
  const rows = useMemo(() => mergeBuckets(report.timeline, 40), [report]);
  return (
    <details className="mt-4 text-sm">
      <summary className="w-fit text-link underline-offset-4 hover:underline">Show as a table</summary>
      <div className="mt-3 max-h-72 overflow-auto rounded-lg border border-line" tabIndex={0} role="region" aria-label="Traffic table">
        <table className="w-full text-right tabular-nums">
          <thead className="sticky top-0 bg-raised">
            <tr>
              <th className="px-3 py-2 text-left font-medium">From</th>
              {series.map(({ key, label }) => (
                <th key={key} className="px-3 py-2 font-medium">
                  {label}
                </th>
              ))}
              <th className="px-3 py-2 font-medium">Packets</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.startUs} className="border-t border-line">
                <td className="px-3 py-1.5 text-left">{formatClock(row.startUs)}</td>
                {series.map(({ key }) => (
                  <td key={key} className="px-3 py-1.5">
                    {formatBytes(row[key])}
                  </td>
                ))}
                <td className="px-3 py-1.5">{formatCount(row.packets)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  );
}
