import { InfoIcon, SirenIcon, WarningDiamondIcon, WarningIcon, type Icon } from "@phosphor-icons/react";
import { cn } from "@/lib/cn";
import type { Severity } from "@/lib/report";

const looks: Record<Severity, { icon: Icon; text: string; bar: string }> = {
  critical: { icon: SirenIcon, text: "text-critical", bar: "bg-critical" },
  high: { icon: WarningIcon, text: "text-high", bar: "bg-high" },
  medium: { icon: WarningDiamondIcon, text: "text-medium", bar: "bg-medium" },
  low: { icon: InfoIcon, text: "text-low", bar: "bg-low" },
};

export function severityBar(severity: Severity): string {
  return looks[severity].bar;
}

export function SeverityLabel({ severity, className }: { severity: Severity; className?: string }) {
  const { icon: SeverityIcon, text } = looks[severity];
  return (
    <span className={cn("inline-flex items-center gap-1.5 text-sm font-medium capitalize", text, className)}>
      <SeverityIcon weight="duotone" size={18} aria-hidden />
      {severity}
    </span>
  );
}
