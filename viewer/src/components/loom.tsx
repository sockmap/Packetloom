import { useMemo, type ReactNode } from "react";
import { severityBar } from "@/components/ui/severity";
import { cn } from "@/lib/cn";
import { formatBytes, formatClock, formatDuration } from "@/lib/format";
import type { Finding, Flow, Report } from "@/lib/report";
import { groupThreads, placeSpan, type Thread } from "@/lib/threads";

const flowColour: Record<string, string> = { tcp: "bg-tcp", udp: "bg-udp" };

function Row({ label, detail, children }: { label: ReactNode; detail: ReactNode; children: ReactNode }) {
  return (
    <div className="grid gap-x-4 gap-y-1 py-1.5 sm:grid-cols-[17rem_1fr] sm:items-center">
      <div className="flex min-w-0 items-baseline justify-between gap-3 text-xs">
        <span className="truncate">{label}</span>
        <span className="shrink-0 text-muted tabular-nums">{detail}</span>
      </div>
      <div className="relative h-4">
        <span aria-hidden className="absolute inset-x-0 top-1/2 h-px bg-line" />
        {children}
      </div>
    </div>
  );
}

function FindingRow({ finding, report, onOpen }: { finding: Finding; report: Report; onOpen: (id: string) => void }) {
  const span = placeSpan(finding.first_us, finding.last_us, report.capture);
  const name = `${finding.title}, ${finding.severity}, ${formatClock(finding.first_us)} to ${formatClock(finding.last_us)}`;
  return (
    <Row label={<span className="font-medium">{finding.title}</span>} detail={finding.severity}>
      <button
        type="button"
        title={name}
        aria-label={`Open ${name}`}
        onClick={() => onOpen(finding.id)}
        style={{ left: `min(${span.left}%, calc(100% - 10px))`, width: `max(${span.width}%, 10px)` }}
        className={cn("absolute inset-y-0 origin-left animate-draw rounded-sm hover:opacity-80", severityBar(finding.severity))}
      />
    </Row>
  );
}

function describeFlow(flow: Flow): string {
  const size = formatBytes(flow.client.bytes + flow.server.bytes);
  return `${flow.transport} port ${flow.server.port}, ${size}, ${formatDuration(flow.last_us - flow.first_us)} from ${formatClock(flow.first_us)}`;
}

function ThreadRow({ thread, report }: { thread: Thread; report: Report }) {
  return (
    <Row
      label={
        <span className="font-mono">
          {thread.client} <span className="text-muted">to</span> {thread.server}
        </span>
      }
      detail={formatBytes(thread.bytes)}
    >
      {thread.flows.map((flow) => {
        const span = placeSpan(flow.first_us, flow.last_us, report.capture);
        return (
          <span
            key={flow.id}
            title={describeFlow(flow)}
            style={{ left: `min(${span.left}%, calc(100% - 4px))`, width: `max(${span.width}%, 4px)` }}
            className={cn("absolute top-1 h-2 origin-left animate-draw rounded-full ring-1 ring-surface", flowColour[flow.transport] ?? "bg-other")}
          />
        );
      })}
    </Row>
  );
}

function TimeAxis({ report }: { report: Report }) {
  const { first_us: first, last_us: last } = report.capture;
  return (
    <div className="mt-2 grid gap-x-4 sm:grid-cols-[17rem_1fr]">
      <span className="hidden sm:block" />
      <div className="flex justify-between border-t border-line pt-1.5 text-xs text-muted tabular-nums">
        {[0, 0.5, 1].map((share) => (
          <span key={share}>{formatClock(first + (last - first) * share)}</span>
        ))}
      </div>
    </div>
  );
}

export function Loom({ report, onOpenFinding }: { report: Report; onOpenFinding: (id: string) => void }) {
  const threads = useMemo(() => groupThreads(report.flows, 12), [report]);
  const findings = report.findings.slice(0, 12);
  return (
    <div>
      {findings.length > 0 && (
        <div className="mb-3 border-b border-line pb-3">
          {findings.map((finding) => (
            <FindingRow key={finding.id} finding={finding} report={report} onOpen={onOpenFinding} />
          ))}
        </div>
      )}
      {threads.map((thread) => (
        <ThreadRow key={thread.key} thread={thread} report={report} />
      ))}
      <TimeAxis report={report} />
    </div>
  );
}
