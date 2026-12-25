import { ArrowRightIcon, CheckCircleIcon, MinusCircleIcon } from "@phosphor-icons/react";
import { Button } from "@/components/ui/button";
import { SeverityLabel } from "@/components/ui/severity";
import { formatCount, formatDate, formatDuration, formatEvidence, humanise } from "@/lib/format";
import type { Evidence, Finding } from "@/lib/report";

function limitReached({ value, threshold, limit }: Evidence): boolean {
  if (value === null || threshold === null) {
    return false;
  }
  return limit === "at_most" ? value <= threshold : value >= threshold;
}

function EvidenceRow({ item }: { item: Evidence }) {
  const reached = limitReached(item);
  const LimitIcon = reached ? CheckCircleIcon : MinusCircleIcon;
  return (
    <tr className="border-t border-line first:border-t-0">
      <th scope="row" className="py-2.5 pr-3 text-left font-normal text-muted">
        {humanise(item.name)}
      </th>
      <td className="py-2.5 pr-3 text-right font-medium tabular-nums">{formatEvidence(item.value, item.unit)}</td>
      <td className="py-2.5 text-right text-muted sm:w-44">
        {item.threshold !== null && item.limit !== null && (
          <span className="inline-flex items-center gap-1.5">
            {item.limit === "at_least" ? "min" : "max"} {formatEvidence(item.threshold, item.unit)}
            <LimitIcon weight="duotone" size={18} aria-label={reached ? "limit met" : "limit not met"} className={reached ? "text-link" : "text-muted"} />
          </span>
        )}
      </td>
    </tr>
  );
}

export function FindingDetail({ finding, onShowFlows }: { finding: Finding; onShowFlows: (finding: Finding) => void }) {
  return (
    <article aria-labelledby="finding-title" className="min-w-0 rounded-xl border border-line bg-surface p-4 sm:p-6">
      <SeverityLabel severity={finding.severity} />
      <h2 id="finding-title" className="mt-2 text-2xl font-semibold tracking-tight text-balance">
        {finding.title}
      </h2>
      <p className="mt-2 max-w-[65ch] break-words text-pretty">{finding.summary}.</p>
      <dl className="mt-5 grid gap-4 text-sm sm:grid-cols-2">
        {[
          ["Source", finding.source],
          ["Target", finding.target],
          ["First seen", formatDate(finding.first_us)],
          ["Lasted", formatDuration(finding.last_us - finding.first_us)],
        ].map(([label, value]) => (
          <div key={label} className="min-w-0">
            <dt className="text-muted">{label}</dt>
            <dd className="font-mono break-words">{value}</dd>
          </div>
        ))}
      </dl>
      <h3 className="mt-6 mb-1 font-semibold">Evidence</h3>
      <table className="w-full text-sm">
        <tbody>
          {finding.evidence.map((item) => (
            <EvidenceRow key={item.name} item={item} />
          ))}
        </tbody>
      </table>
      {finding.samples.length > 0 && (
        <>
          <h3 className="mt-6 mb-2 font-semibold">Samples</h3>
          <ul className="flex flex-wrap gap-2 font-mono text-xs">
            {finding.samples.map((sample, index) => (
              <li key={index} className="rounded-md bg-raised px-2 py-1 break-all">
                {sample}
              </li>
            ))}
          </ul>
        </>
      )}
      <Button variant="solid" className="mt-6" onClick={() => onShowFlows(finding)}>
        Show {formatCount(finding.flow_ids.length)} of {formatCount(finding.flow_count)} flows
        <ArrowRightIcon weight="duotone" size={18} aria-hidden />
      </Button>
    </article>
  );
}
