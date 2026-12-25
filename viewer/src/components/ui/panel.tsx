import type { ReactNode } from "react";
import { cn } from "@/lib/cn";

interface PanelProps {
  title: string;
  description?: string;
  action?: ReactNode;
  className?: string;
  children: ReactNode;
}

export function Panel({ title, description, action, className, children }: PanelProps) {
  return (
    <section className={className}>
      <header className="mb-5 flex flex-wrap items-end justify-between gap-x-6 gap-y-2">
        <div>
          <h2 className="font-stitch text-3xl leading-none">{title}</h2>
          {description && <p className="mt-2 max-w-[65ch] text-walnut">{description}</p>}
        </div>
        {action}
      </header>
      {children}
    </section>
  );
}

export function EmptyNote({ children }: { children: ReactNode }) {
  return <p className="patch bg-linen-pale px-6 py-10 text-center text-walnut">{children}</p>;
}

export function Seam({ className }: { className?: string }) {
  return <hr aria-hidden className={cn("border-t-2 border-dashed border-weft", className)} />;
}
