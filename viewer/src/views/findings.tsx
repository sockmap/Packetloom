import { useRef } from "react";
import { FindingDetail } from "@/components/finding-detail";
import { EmptyNote, Seam } from "@/components/ui/panel";
import { severityWeave } from "@/components/ui/severity";
import { cn } from "@/lib/cn";
import type { Finding, Report } from "@/lib/report";

interface FindingsProps {
  report: Report;
  selected: string | null;
  onSelect: (id: string) => void;
  onShowFlows: (finding: Finding) => void;
}

export function Findings({ report, selected, onSelect, onShowFlows }: FindingsProps) {
  const detail = useRef<HTMLDivElement>(null);
  const current = report.findings.find((finding) => finding.id === selected) ?? report.findings[0];
  if (!current) {
    return <EmptyNote>No detector reached its limits in this capture. That is not proof that the traffic is harmless.</EmptyNote>;
  }

  function select(id: string) {
    onSelect(id);
    if (window.matchMedia?.("(max-width: 1023px)").matches) {
      requestAnimationFrame(() => detail.current?.scrollIntoView({ behavior: "smooth", block: "start" }));
    }
  }

  return (
    <div>
      <ul className="grid max-h-[26rem] grid-cols-2 gap-3 overflow-y-auto p-1 sm:grid-cols-[repeat(auto-fill,minmax(13rem,1fr))]" aria-label="Findings">
        {report.findings.map((finding) => {
          const chosen = finding.id === current.id;
          return (
            <li key={finding.id} className="grid min-w-0">
              <button
                type="button"
                aria-pressed={chosen}
                onClick={() => select(finding.id)}
                className={cn("flex min-w-0 flex-col text-left transition-colors", chosen ? "bg-saffron text-[#2b211c]" : "bg-linen-pale hover:bg-linen-deep")}
              >
                <span aria-hidden className={cn("block h-6 w-full border-2 border-iron", severityWeave(finding.severity))} />
                <span className="block w-full px-3 py-2.5">
                  <span className="block leading-tight font-bold">{finding.title}</span>
                  <span className="mt-1 block truncate font-mono text-xs">{finding.source}</span>
                  <span className="mt-1 block capitalize">{finding.severity}</span>
                </span>
              </button>
            </li>
          );
        })}
      </ul>
      <Seam className="my-8" />
      <div ref={detail} className="min-w-0 scroll-mt-4">
        <FindingDetail finding={current} onShowFlows={onShowFlows} />
      </div>
    </div>
  );
}
