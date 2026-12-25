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
    <tr className="border-t-2 border-dashed border-weft first:border-t-0">
      <th scope="row" className="py-2.5 pr-3 text-left font-normal text-walnut">
        {humanise(item.name)}
      </th>
      <td className="py-2.5 pr-3 text-right font-bold tabular-nums">{formatEvidence(item.value, item.unit)}</td>
      <td className="py-2.5 text-right text-walnut sm:w-44">
        {item.threshold !== null && item.limit !== null && (
          <span className="inline-flex items-center gap-1.5">
            {item.limit === "at_least" ? "min" : "max"} {formatEvidence(item.threshold, item.unit)}
            <LimitIcon weight="duotone" size={18} aria-label={reached ? "limit met" : "limit not met"} className={reached ? "text-alarm" : "text-walnut"} />
          </span>
        )}
      </td>
    </tr>
  );
}

export function FindingDetail({ finding, onShowFlows }: { finding: Finding; onShowFlows: (finding: Finding) => void }) {
  const facts = [
    ["Source", finding.source],
    ["Target", finding.target],
    ["First seen", formatDate(finding.first_us)],
    ["Lasted", formatDuration(finding.last_us - finding.first_us)],
  ];
  return (
    <article aria-labelledby="finding-title" className="grid min-w-0 gap-x-10 gap-y-8 xl:grid-cols-[1fr_1.15fr]">
      <div className="min-w-0">
        <SeverityLabel severity={finding.severity} className="text-lg" />
        <h2 id="finding-title" className="mt-1 font-stitch text-5xl leading-none text-balance">
          {finding.title}
        </h2>
        <p className="mt-4 max-w-[60ch] text-lg break-words text-pretty">{finding.summary}.</p>
        <dl className="mt-6 grid grid-cols-[auto_1fr] gap-x-5 gap-y-1.5">
          {facts.map(([label, value]) => (
            <div key={label} className="contents">
              <dt className="text-walnut">{label}</dt>
              <dd className="min-w-0 self-center font-mono text-sm break-words">{value}</dd>
            </div>
          ))}
        </dl>
        <Button variant="solid" className="mt-7" onClick={() => onShowFlows(finding)}>
          Show {formatCount(finding.flow_ids.length)} of {formatCount(finding.flow_count)} flows
          <ArrowRightIcon weight="duotone" size={20} aria-hidden />
        </Button>
      </div>
      <div className="min-w-0">
        <h3 className="mb-2 font-stitch text-2xl">Evidence</h3>
        <table className="w-full border-y-2 border-iron">
          <tbody>
            {finding.evidence.map((item) => (
              <EvidenceRow key={item.name} item={item} />
            ))}
          </tbody>
        </table>
        {finding.samples.length > 0 && (
          <>
            <h3 className="mt-7 mb-2 font-stitch text-2xl">Samples</h3>
            <ul className="flex flex-wrap gap-x-5 gap-y-1.5 font-mono text-sm">
              {finding.samples.map((sample, index) => (
                <li key={index} className="border-l-4 border-saffron pl-2 break-all">
                  {sample}
                </li>
              ))}
            </ul>
          </>
        )}
      </div>
    </article>
  );
}
