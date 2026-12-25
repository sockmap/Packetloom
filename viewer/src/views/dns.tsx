import { useMemo, useState } from "react";
import { SearchField } from "@/components/ui/field";
import { Pager, usePages } from "@/components/ui/pager";
import { EmptyNote, Panel } from "@/components/ui/panel";
import { formatClock, formatCount, formatDuration } from "@/lib/format";
import type { Lookup, Report } from "@/lib/report";

function responseTime({ query_us: query, response_us: response }: Lookup): string {
  if (response === null) {
    return "no answer";
  }
  return query === null ? "question not captured" : formatDuration(response - query);
}

function LookupRow({ lookup }: { lookup: Lookup }) {
  const time = lookup.query_us ?? lookup.response_us ?? 0;
  return (
    <li className="grid gap-x-4 gap-y-1 border-t-2 border-dashed border-weft py-3 first:border-t-0 lg:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)_15rem]">
      <div className="min-w-0">
        <p className="font-mono text-sm break-all">{lookup.name}</p>
        <p className="mt-0.5 text-walnut">
          {lookup.type} from {lookup.client}
        </p>
      </div>
      <p className="line-clamp-3 min-w-0 font-mono text-xs break-all text-walnut">{lookup.answers.map((answer) => answer.data).join(", ")}</p>
      <p className="text-walnut tabular-nums lg:text-right">
        {formatClock(time)}, {lookup.response_code && `${lookup.response_code}, `}
        {responseTime(lookup)}
      </p>
    </li>
  );
}

export function Dns({ report }: { report: Report }) {
  const [query, setQuery] = useState("");
  const shown = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return report.dns.filter((lookup) =>
      [lookup.name, lookup.client, lookup.type, lookup.response_code, ...lookup.answers.map((answer) => answer.data)]
        .join(" ")
        .toLowerCase()
        .includes(needle),
    );
  }, [report, query]);
  const { page, pages, setPage, visible } = usePages(shown, 25);
  const partial = report.totals.dns > report.dns.length;
  return (
    <Panel
      title="DNS lookups"
      description={partial ? `The report holds ${formatCount(report.dns.length)} of ${formatCount(report.totals.dns)} lookups. Raise --report-dns to see more.` : undefined}
    >
      {report.dns.length > 0 && (
        <div className="mb-3 flex">
          <SearchField label="Search lookups" placeholder="Name, client, answer" value={query} onChange={setQuery} />
        </div>
      )}
      {visible.length === 0 ? (
        <EmptyNote>{report.dns.length === 0 ? "This capture has no DNS traffic." : "No lookup matches this search."}</EmptyNote>
      ) : (
        <ul>
          {visible.map((lookup, index) => (
            <LookupRow key={`${page}-${index}`} lookup={lookup} />
          ))}
        </ul>
      )}
      <Pager page={page} pages={pages} total={shown.length} noun={shown.length === 1 ? "lookup" : "lookups"} onChange={setPage} />
    </Panel>
  );
}
