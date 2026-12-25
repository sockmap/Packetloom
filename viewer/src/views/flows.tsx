import { CaretDownIcon, XIcon } from "@phosphor-icons/react";
import { useMemo, useState } from "react";
import { Button } from "@/components/ui/button";
import { SearchField, SelectField } from "@/components/ui/field";
import { Pager, usePages } from "@/components/ui/pager";
import { EmptyNote, Panel } from "@/components/ui/panel";
import { cn } from "@/lib/cn";
import { formatBytes, formatClock, formatCount, formatDuration, formatEndpoint, humanise } from "@/lib/format";
import type { Finding, Flow, FlowSide, Report } from "@/lib/report";

type Order = "bytes" | "time" | "duration";

const orders: Record<Order, (a: Flow, b: Flow) => number> = {
  bytes: (a, b) => b.client.bytes + b.server.bytes - a.client.bytes - a.server.bytes,
  time: (a, b) => a.first_us - b.first_us,
  duration: (a, b) => b.last_us - b.first_us - (a.last_us - a.first_us),
};

function matches(flow: Flow, query: string): boolean {
  const text = [
    formatEndpoint(flow.client.address, flow.client.port),
    formatEndpoint(flow.server.address, flow.server.port),
    flow.state,
    flow.transport,
    flow.application,
    flow.tls?.server_name ?? "",
  ].join(" ");
  return text.toLowerCase().includes(query);
}

function SideDetail({ title, side }: { title: string; side: FlowSide }) {
  const rows: [string, string][] = [
    ["Packets", formatCount(side.packets)],
    ["Payload", formatBytes(side.payload_bytes)],
  ];
  if (side.stream) {
    rows.push(
      ["Reassembled", formatBytes(side.stream.delivered_bytes)],
      ["Sent again", formatBytes(side.stream.retransmitted_bytes)],
      ["Out of order", `${formatCount(side.stream.out_of_order_segments)} segments`],
      ["Conflicting", formatBytes(side.stream.conflicting_bytes)],
      ["Missing", formatBytes(side.stream.missing_bytes)],
    );
  }
  return (
    <div>
      <h4 className="mb-1 font-stitch text-xl">{title}</h4>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
        {rows.map(([label, value]) => (
          <div key={label} className="contents">
            <dt className="text-walnut">{label}</dt>
            <dd className="tabular-nums">{value}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

function FlowRow({ flow }: { flow: Flow }) {
  const [open, setOpen] = useState(false);
  return (
    <li className="border-t-2 border-dashed border-weft first:border-t-0">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="grid w-full grid-cols-[1fr_auto] items-center gap-x-4 gap-y-1 py-3 text-left transition-colors hover:bg-linen-pale lg:grid-cols-[minmax(0,1fr)_7rem_7rem_6rem_6rem_1.5rem] lg:px-2"
      >
        <span className="min-w-0 font-mono text-xs break-all">
          {formatEndpoint(flow.client.address, flow.client.port)} <span className="text-walnut">to</span>{" "}
          {formatEndpoint(flow.server.address, flow.server.port)}
          {flow.tls?.server_name && <span className="mt-0.5 block font-sans text-base font-bold">{flow.tls.server_name}</span>}
        </span>
        <CaretDownIcon weight="duotone" size={18} aria-hidden className={cn("text-walnut transition-transform lg:order-last", open && "rotate-180")} />
        <span className="col-span-2 flex flex-wrap gap-x-4 text-walnut lg:col-span-4 lg:grid lg:grid-cols-[7rem_7rem_6rem_6rem] lg:gap-x-4">
          <span>{flow.application ? `${flow.transport} / ${flow.application}` : flow.transport}</span>
          <span>{humanise(flow.state)}</span>
          <span className="tabular-nums">{formatClock(flow.first_us)}</span>
          <span className="text-iron tabular-nums lg:text-right">{formatBytes(flow.client.bytes + flow.server.bytes)}</span>
        </span>
      </button>
      {open && (
        <div className="grid gap-5 mb-3 border-l-8 border-dye bg-linen-pale p-5 sm:grid-cols-3">
          <SideDetail title="From the client" side={flow.client} />
          <SideDetail title="From the server" side={flow.server} />
          <div>
            <h4 className="mb-1 font-stitch text-xl">Flow {flow.id}</h4>
            <p className="text-walnut">Lasted {formatDuration(flow.last_us - flow.first_us)}</p>
            {flow.tls && (
              <p className="text-walnut">
                {flow.tls.highest_version}, {flow.tls.cipher_suites} cipher suites
                {flow.tls.alpn.length > 0 && `, offers ${flow.tls.alpn.join(" and ")}`}
                {flow.tls.encrypted_client_hello && ", encrypted hello extension present"}
              </p>
            )}
          </div>
        </div>
      )}
    </li>
  );
}

interface FlowsProps {
  report: Report;
  focus: Finding | null;
  onClearFocus: () => void;
}

export function Flows({ report, focus, onClearFocus }: FlowsProps) {
  const [query, setQuery] = useState("");
  const [transport, setTransport] = useState("all");
  const [order, setOrder] = useState<Order>("bytes");
  const transports = useMemo(() => [...new Set(report.flows.map((flow) => flow.transport))].sort(), [report]);
  const shown = useMemo(() => {
    const ids = focus && new Set(focus.flow_ids);
    const needle = query.trim().toLowerCase();
    return report.flows
      .filter((flow) => (!ids || ids.has(flow.id)) && (transport === "all" || flow.transport === transport) && matches(flow, needle))
      .sort(orders[order]);
  }, [report, focus, query, transport, order]);
  const { page, pages, setPage, visible } = usePages(shown, 25);
  const partial = report.totals.flows > report.flows.length;

  return (
    <Panel
      title="Flows"
      description={partial ? `The report holds ${formatCount(report.flows.length)} of ${formatCount(report.totals.flows)} flows. Raise --report-flows to see more.` : undefined}
    >
      {focus && (
        <div className="mb-3 flex items-center justify-between gap-3 bg-saffron px-4 py-1.5 text-[#2b211c]">
          <span>Only flows from the finding {focus.title}</span>
          <Button variant="quiet" size="small" className="text-inherit hover:bg-black/10" onClick={onClearFocus}>
            <XIcon weight="duotone" size={16} aria-hidden /> Clear
          </Button>
        </div>
      )}
      <div className="mb-3 flex flex-wrap gap-2">
        <SearchField label="Search flows" placeholder="Address, port, server name" value={query} onChange={setQuery} />
        <SelectField
          label="Transport"
          value={transport}
          onChange={setTransport}
          options={[{ value: "all", label: "All transports" }, ...transports.map((name) => ({ value: name, label: name.toUpperCase() }))]}
        />
        <SelectField
          label="Order"
          value={order}
          onChange={(value) => setOrder(value as Order)}
          options={[
            { value: "bytes", label: "Largest first" },
            { value: "time", label: "Earliest first" },
            { value: "duration", label: "Longest first" },
          ]}
        />
      </div>
      {visible.length === 0 ? <EmptyNote>No flow matches these filters.</EmptyNote> : <ul>{visible.map((flow) => <FlowRow key={flow.id} flow={flow} />)}</ul>}
      <Pager page={page} pages={pages} total={shown.length} noun={shown.length === 1 ? "flow" : "flows"} onChange={setPage} />
    </Panel>
  );
}
