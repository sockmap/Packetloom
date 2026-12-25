import { InfoIcon, SirenIcon, WarningDiamondIcon, WarningIcon, type Icon } from "@phosphor-icons/react";
import { cn } from "@/lib/cn";
import type { Severity } from "@/lib/report";

const looks: Record<Severity, { icon: Icon; weave: string }> = {
  critical: { icon: SirenIcon, weave: "weave-critical" },
  high: { icon: WarningIcon, weave: "weave-high" },
  medium: { icon: WarningDiamondIcon, weave: "weave-medium" },
  low: { icon: InfoIcon, weave: "weave-low" },
};

export function severityWeave(severity: Severity): string {
  return looks[severity].weave;
}

export function SeverityLabel({ severity, className }: { severity: Severity; className?: string }) {
  const { icon: SeverityIcon } = looks[severity];
  const pressing = severity === "critical" || severity === "high";
  return (
    <span className={cn("inline-flex items-center gap-1.5 font-bold capitalize", pressing ? "text-alarm" : "text-walnut", className)}>
      <SeverityIcon weight="duotone" size={20} aria-hidden />
      {severity}
    </span>
  );
}
