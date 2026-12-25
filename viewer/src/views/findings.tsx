import { useRef } from "react";
import { FindingDetail } from "@/components/finding-detail";
import { EmptyNote } from "@/components/ui/panel";
import { SeverityLabel } from "@/components/ui/severity";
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
    <div className="grid items-start gap-4 lg:grid-cols-[20rem_1fr]">
      <ul className="grid min-w-0 gap-2" aria-label="Findings">
        {report.findings.map((finding) => (
          <li key={finding.id}>
            <button
              type="button"
              aria-pressed={finding.id === current.id}
              onClick={() => select(finding.id)}
              className={cn(
                "w-full rounded-xl border p-3 text-left transition-colors",
                finding.id === current.id ? "border-ink bg-surface" : "border-line hover:bg-surface",
              )}
            >
              <span className="flex items-center justify-between gap-2">
                <span className="font-medium">{finding.title}</span>
                <SeverityLabel severity={finding.severity} className="text-xs" />
              </span>
              <span className="mt-1 block truncate font-mono text-xs text-muted">
                {finding.source} to {finding.target}
              </span>
            </button>
          </li>
        ))}
      </ul>
      <div ref={detail} className="min-w-0 scroll-mt-4">
        <FindingDetail finding={current} onShowFlows={onShowFlows} />
      </div>
    </div>
  );
}
