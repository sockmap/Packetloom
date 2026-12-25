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
    const steps: Record<string, number> = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: tabs.length - 1 };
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
    <div ref={list} role="tablist" aria-label="Report sections" onKeyDown={move} className="flex gap-1 overflow-x-auto p-1">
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
            "inline-flex h-10 shrink-0 items-center gap-2 rounded-lg px-3 text-sm font-medium transition-colors",
            id === active ? "bg-brand text-on-brand" : "text-muted hover:bg-raised hover:text-ink",
          )}
        >
          <TabIcon weight="duotone" size={18} aria-hidden />
          {label}
          {count !== undefined && <span className="tabular-nums opacity-75">{count}</span>}
        </button>
      ))}
    </div>
  );
}
