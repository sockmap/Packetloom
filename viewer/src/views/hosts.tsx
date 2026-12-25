import { EmptyNote, Panel } from "@/components/ui/panel";
import { formatBytes, formatCount } from "@/lib/format";
import type { Report } from "@/lib/report";

export function Hosts({ report }: { report: Report }) {
  const largest = Math.max(1, ...report.hosts.map((host) => host.sent_bytes + host.received_bytes));
  const partial = report.totals.hosts > report.hosts.length;
  return (
    <Panel
      title="Hosts"
      description={partial ? `The ${formatCount(report.hosts.length)} busiest of ${formatCount(report.totals.hosts)} addresses.` : undefined}
    >
      {report.hosts.length === 0 ? (
        <EmptyNote>This capture has no IP traffic.</EmptyNote>
      ) : (
        <table className="w-full text-right text-sm tabular-nums">
          <thead className="text-muted">
            <tr>
              <th className="pb-2 text-left font-normal">Address</th>
              <th className="pb-2 font-normal">Sent</th>
              <th className="pb-2 font-normal">Received</th>
              <th className="hidden pb-2 font-normal sm:table-cell">Packets</th>
            </tr>
          </thead>
          <tbody>
            {report.hosts.map((host) => (
              <tr key={host.address} className="border-t border-line">
                <th scope="row" className="py-2.5 pr-3 text-left font-normal">
                  <span className="font-mono text-xs break-all">{host.address}</span>
                  <span
                    aria-hidden
                    className="mt-1 block h-1.5 max-w-56 rounded-r-full bg-tcp"
                    style={{ width: `max(2px, ${((host.sent_bytes + host.received_bytes) / largest) * 100}%)` }}
                  />
                </th>
                <td className="py-2.5 whitespace-nowrap">{formatBytes(host.sent_bytes)}</td>
                <td className="py-2.5 pl-3 whitespace-nowrap">{formatBytes(host.received_bytes)}</td>
                <td className="hidden py-2.5 sm:table-cell">{formatCount(host.sent_packets + host.received_packets)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Panel>
  );
}
