import { FileXIcon } from "@phosphor-icons/react";
import { Loom } from "@/components/loom";
import { TrafficChart, TrafficTable } from "@/components/traffic-chart";
import { EmptyNote, Panel } from "@/components/ui/panel";
import { formatBytes, formatCompact, formatCount, formatDuration, humanise } from "@/lib/format";
import type { Report } from "@/lib/report";

function Figures({ report }: { report: Report }) {
  const { capture, totals } = report;
  const figures = [
    ["Packets", formatCompact(capture.packets)],
    ["On the wire", formatBytes(capture.wire_bytes)],
    ["Length", formatDuration(capture.last_us - capture.first_us)],
    ["Hosts", formatCompact(totals.hosts)],
    ["Flows", formatCompact(totals.flows)],
    ["DNS lookups", formatCompact(totals.dns)],
  ];
  return (
    <dl className="grid grid-cols-3 gap-x-6 gap-y-4 border-y-2 border-iron py-4 sm:grid-cols-6 xl:flex xl:justify-between">
      {figures.map(([label, value]) => (
        <div key={label} className="flex flex-col-reverse justify-end">
          <dt className="text-walnut">{label}</dt>
          <dd className="font-stitch text-3xl leading-none">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function Problems({ report }: { report: Report }) {
  const { capture } = report;
  const notes = [
    ...report.issues.slice(0, 20).map((issue) => `At byte ${formatCount(issue.offset)}: ${issue.message}`),
    ...report.decode_problems.map((problem) => `${formatCount(problem.packets)} packets: ${humanise(problem.name).toLowerCase()}`),
  ];
  if (capture.untracked_packets > 0) {
    notes.push(`${formatCount(capture.untracked_packets)} packets were not tracked because the flow limit was reached`);
  }
  if (capture.bad_header_checksums > 0) {
    notes.push(`${formatCount(capture.bad_header_checksums)} packets have a wrong IPv4 header checksum`);
  }
  if (notes.length === 0) {
    return null;
  }
  return (
    <Panel title="Problems in the capture" description="The readable part was still analysed.">
      <ul className="space-y-2">
        {notes.map((note) => (
          <li key={note} className="flex items-start gap-2">
            <FileXIcon weight="duotone" size={18} aria-hidden className="mt-0.5 shrink-0 text-alarm" />
            {note}
          </li>
        ))}
      </ul>
    </Panel>
  );
}

function Protocols({ report }: { report: Report }) {
  const rows = [...report.protocols].sort((a, b) => b.bytes - a.bytes);
  return (
    <Panel title="Protocols">
      <table className="w-full max-w-2xl text-right tabular-nums">
        <thead className="text-walnut">
          <tr>
            <th className="pb-2 text-left font-normal">Protocol</th>
            <th className="pb-2 font-normal">Packets</th>
            <th className="pb-2 font-normal">Bytes</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.name} className="border-t-2 border-dashed border-weft">
              <th scope="row" className="py-2 text-left font-bold">
                {humanise(row.name)}
              </th>
              <td className="py-2">{formatCount(row.packets)}</td>
              <td className="py-2">{formatBytes(row.bytes)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Panel>
  );
}

export function Overview({ report, onOpenFinding }: { report: Report; onOpenFinding: (id: string) => void }) {
  if (report.capture.packets === 0) {
    return (
      <div className="space-y-10">
        <EmptyNote>This capture holds no packets.</EmptyNote>
        <Problems report={report} />
      </div>
    );
  }
  return (
    <div className="space-y-10">
      <Figures report={report} />
      <div>
        <TrafficChart report={report} />
        <TrafficTable report={report} />
      </div>
      <Panel
        title="Threads"
        description={
          report.findings.length > 0
            ? "Findings first, then the twelve busiest pairs of hosts. Each coloured thread is one flow, placed by time."
            : "The twelve busiest pairs of hosts. Each coloured thread is one flow, placed by time."
        }
      >
        <Loom report={report} onOpenFinding={onOpenFinding} />
      </Panel>
      <Protocols report={report} />
      <Problems report={report} />
    </div>
  );
}
