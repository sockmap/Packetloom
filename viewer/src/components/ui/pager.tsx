import { CaretLeftIcon, CaretRightIcon } from "@phosphor-icons/react";
import { useState } from "react";
import { formatCount } from "@/lib/format";
import { Button } from "./button";

export function usePages<Item>(items: Item[], size: number) {
  const [requested, setPage] = useState(0);
  const pages = Math.max(1, Math.ceil(items.length / size));
  const page = Math.min(requested, pages - 1);
  return { page, pages, setPage, visible: items.slice(page * size, (page + 1) * size) };
}

interface PagerProps {
  page: number;
  pages: number;
  total: number;
  noun: string;
  onChange: (page: number) => void;
}

export function Pager({ page, pages, total, noun, onChange }: PagerProps) {
  return (
    <div className="mt-4 flex items-center justify-between gap-3 text-sm text-muted">
      <span aria-live="polite">
        {formatCount(total)} {noun}
      </span>
      {pages > 1 && (
        <div className="flex items-center gap-2">
          <Button size="icon" aria-label="Previous page" disabled={page === 0} onClick={() => onChange(page - 1)}>
            <CaretLeftIcon weight="duotone" size={18} />
          </Button>
          <span className="tabular-nums">
            {page + 1} / {pages}
          </span>
          <Button size="icon" aria-label="Next page" disabled={page === pages - 1} onClick={() => onChange(page + 1)}>
            <CaretRightIcon weight="duotone" size={18} />
          </Button>
        </div>
      )}
    </div>
  );
}
