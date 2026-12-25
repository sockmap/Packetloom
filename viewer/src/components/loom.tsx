import { useMemo, type ReactNode } from "react";
import { severityWeave } from "@/components/ui/severity";
import { cn } from "@/lib/cn";
import { formatBytes, formatClock, formatDuration } from "@/lib/format";
import type { Finding, Flow, Report } from "@/lib/report";
import { groupThreads, placeSpan, type Thread } from "@/lib/threads";

const flowColour: Record<string, string> = { tcp: "bg-tcp", udp: "bg-udp" };

const columns = "grid gap-x-5 lg:grid-cols-[18rem_1fr]";

interface RowProps {
  label: ReactNode;
  detail: ReactNode;
  over: boolean;
  children: ReactNode;
}

function Row({ label, detail, over, children }: RowProps) {
  return (
    <div className={columns}>
      <div className="flex min-w-0 items-center justify-between gap-3 text-sm">
        <span className="truncate">{label}</span>
        <span className="shrink-0 text-walnut tabular-nums">{detail}</span>
      </div>
      <div className="warp relative h-8">
        <span aria-hidden className={cn("absolute inset-x-0 top-[calc(50%-1.5px)] h-[3px]", over ? "weft-over" : "weft-under")} />
        {children}
      </div>
    </div>
  );
}

interface FindingRowProps {
  finding: Finding;
  report: Report;
  over: boolean;
  onOpen: (id: string) => void;
}

function FindingRow({ finding, report, over, onOpen }: FindingRowProps) {
  const span = placeSpan(finding.first_us, finding.last_us, report.capture);
  const name = `${finding.title}, ${finding.severity}, ${formatClock(finding.first_us)} to ${formatClock(finding.last_us)}`;
  return (
    <Row label={<span className="text-base font-bold">{finding.title}</span>} detail={finding.severity} over={over}>
      <button
        type="button"
        title={name}
        aria-label={`Open ${name}`}
        onClick={() => onOpen(finding.id)}
        style={{ left: `min(${span.left}%, calc(100% - 10px))`, width: `max(${span.width}%, 10px)` }}
        className={cn("absolute inset-y-1 origin-left animate-draw border-2 border-iron hover:border-dye", severityWeave(finding.severity))}
      />
    </Row>
  );
}

function describeFlow(flow: Flow): string {
  const size = formatBytes(flow.client.bytes + flow.server.bytes);
  return `${flow.transport} port ${flow.server.port}, ${size}, ${formatDuration(flow.last_us - flow.first_us)} from ${formatClock(flow.first_us)}`;
}

function ThreadRow({ thread, report, over }: { thread: Thread; report: Report; over: boolean }) {
  return (
    <Row
      label={
        <span className="font-mono text-xs">
          {thread.client} <span className="text-walnut">to</span> {thread.server}
        </span>
      }
      detail={formatBytes(thread.bytes)}
      over={over}
    >
      {thread.flows.map((flow) => {
        const span = placeSpan(flow.first_us, flow.last_us, report.capture);
        return (
          <span
            key={flow.id}
            title={describeFlow(flow)}
            style={{ left: `min(${span.left}%, calc(100% - 4px))`, width: `max(${span.width}%, 4px)` }}
            className={cn("absolute inset-y-2 origin-left animate-draw ring-2 ring-linen", flowColour[flow.transport] ?? "bg-other")}
          />
        );
      })}
    </Row>
  );
}

function TimeAxis({ report }: { report: Report }) {
  const { first_us: first, last_us: last } = report.capture;
  return (
    <div className="grid gap-x-5 lg:grid-cols-[18rem_1fr]">
      <span className="hidden lg:block" />
      <div className="flex justify-between border-t-2 border-iron pt-1.5 text-sm text-walnut tabular-nums">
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
        <div className="mb-6">
          {findings.map((finding, index) => (
            <FindingRow key={finding.id} over={index % 2 === 0} finding={finding} report={report} onOpen={onOpenFinding} />
          ))}
        </div>
      )}
      {threads.map((thread, index) => (
        <ThreadRow key={thread.key} over={index % 2 === 0} thread={thread} report={report} />
      ))}
      <TimeAxis report={report} />
    </div>
  );
}
