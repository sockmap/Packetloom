import type { Icon } from "@phosphor-icons/react";
import { useRef, type KeyboardEvent } from "react";
import { cn } from "@/lib/cn";

export interface Tab<Id extends string> {
  id: Id;
  label: string;
  icon: Icon;
  count?: number;
}

interface TabsProps<Id extends string> {
  tabs: Tab<Id>[];
  active: Id;
  onChange: (id: Id) => void;
}

export function Tabs<Id extends string>({ tabs, active, onChange }: TabsProps<Id>) {
  const list = useRef<HTMLDivElement>(null);

  function move(event: KeyboardEvent) {
    const index = tabs.findIndex((tab) => tab.id === active);
    const steps: Record<string, number> = { ArrowRight: index + 1, ArrowDown: index + 1, ArrowLeft: index - 1, ArrowUp: index - 1, Home: 0, End: tabs.length - 1 };
    const target = steps[event.key];
    if (target === undefined) {
      return;
    }
    event.preventDefault();
    const next = tabs[(target + tabs.length) % tabs.length];
    if (next) {
      onChange(next.id);
      list.current?.querySelector<HTMLElement>(`#tab-${next.id}`)?.focus();
    }
  }

  return (
    <div ref={list} role="tablist" aria-label="Report sections" onKeyDown={move} className="grid grid-cols-5 lg:grid-cols-1">
      {tabs.map(({ id, label, icon: TabIcon, count }) => (
        <button
          key={id}
          id={`tab-${id}`}
          type="button"
          role="tab"
          aria-selected={id === active}
          aria-controls="report-panel"
          tabIndex={id === active ? 0 : -1}
          onClick={() => onChange(id)}
          className={cn(
            "relative flex min-h-14 flex-col items-center justify-center gap-0.5 text-sm transition-colors lg:min-h-12 lg:flex-row lg:justify-start lg:gap-3 lg:px-5 lg:font-stitch lg:text-2xl",
            id === active ? "bg-saffron text-[#2b211c]" : "text-on-dye hover:bg-black/20",
          )}
        >
          <TabIcon weight="duotone" size={22} aria-hidden />
          {label}
          {count !== undefined && <span className="absolute top-1 right-2 text-xs font-bold tabular-nums lg:static lg:ml-auto lg:font-stitch lg:text-2xl lg:font-normal">{count}</span>}
        </button>
      ))}
    </div>
  );
}
