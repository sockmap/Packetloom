import {
  FileArrowUpIcon,
  FlowArrowIcon,
  GlobeHemisphereWestIcon,
  HardDrivesIcon,
  MoonStarsIcon,
  SunIcon,
  TargetIcon,
  WarningIcon,
  WaveformIcon,
} from "@phosphor-icons/react";
import { useRef, useState, type DragEvent } from "react";
import { Button } from "@/components/ui/button";
import { Tabs, type Tab } from "@/components/ui/tabs";
import { checkReport, readReportFile, ReportError, type Finding, type Report } from "@/lib/report";
import { useTheme } from "@/lib/theme";
import { Dns } from "@/views/dns";
import { Findings } from "@/views/findings";
import { Flows } from "@/views/flows";
import { Hosts } from "@/views/hosts";
import { Overview } from "@/views/overview";
import { Welcome } from "@/views/welcome";

type Section = "overview" | "findings" | "flows" | "dns" | "hosts";

interface OpenReport {
  report: Report;
  synthetic: boolean;
  key: number;
}

function ReportView({ report }: { report: Report }) {
  const [section, setSection] = useState<Section>("overview");
  const [findingId, setFindingId] = useState<string | null>(null);
  const [focus, setFocus] = useState<Finding | null>(null);
  const tabs: Tab<Section>[] = [
    { id: "overview", label: "Overview", icon: WaveformIcon },
    { id: "findings", label: "Findings", icon: TargetIcon, count: report.findings.length },
    { id: "flows", label: "Flows", icon: FlowArrowIcon },
    { id: "dns", label: "DNS", icon: GlobeHemisphereWestIcon },
    { id: "hosts", label: "Hosts", icon: HardDrivesIcon },
  ];

  function openFinding(id: string) {
    setFindingId(id);
    setSection("findings");
  }

  function showFlows(finding: Finding) {
    setFocus(finding);
    setSection("flows");
  }

  return (
    <>
      <Tabs tabs={tabs} active={section} onChange={setSection} />
      <div id="report-panel" role="tabpanel" aria-labelledby={`tab-${section}`} className="mt-4">
        {section === "overview" && <Overview report={report} onOpenFinding={openFinding} />}
        {section === "findings" && <Findings report={report} selected={findingId} onSelect={setFindingId} onShowFlows={showFlows} />}
        {section === "flows" && <Flows report={report} focus={focus} onClearFocus={() => setFocus(null)} />}
        {section === "dns" && <Dns report={report} />}
        {section === "hosts" && <Hosts report={report} />}
      </div>
    </>
  );
}

export function App() {
  const { theme, toggle } = useTheme();
  const picker = useRef<HTMLInputElement>(null);
  const [open, setOpen] = useState<OpenReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);

  async function load(read: () => Promise<Report>, synthetic: boolean) {
    setLoading(true);
    setError(null);
    try {
      const report = await read();
      setOpen((previous) => ({ report, synthetic, key: (previous?.key ?? 0) + 1 }));
    } catch (problem) {
      setError(problem instanceof ReportError ? problem.message : "The file could not be read.");
    } finally {
      setLoading(false);
    }
  }

  function openFile(file: File | undefined) {
    if (file) {
      void load(() => readReportFile(file), false);
    }
  }

  function openSample() {
    void load(async () => checkReport((await import("@/sample/incident-day.json")).default), true);
  }

  function drop(event: DragEvent) {
    event.preventDefault();
    setDragging(false);
    openFile(event.dataTransfer.files[0]);
  }

  return (
    <div
      className="min-h-dvh"
      onDragOver={(event) => {
        event.preventDefault();
        setDragging(true);
      }}
      onDragLeave={(event) => event.currentTarget === event.target && setDragging(false)}
      onDrop={drop}
    >
      <input
        ref={picker}
        type="file"
        accept=".json,application/json"
        className="hidden"
        aria-label="Report file"
        onChange={(event) => {
          openFile(event.target.files?.[0]);
          event.target.value = "";
        }}
      />
      <header className="border-b border-line bg-surface">
        <div className="mx-auto flex h-16 max-w-7xl items-center gap-3 px-4 sm:px-6">
          <img src="./logo.svg" alt="" className="size-8" />
          <span className="text-lg font-semibold tracking-tight">Packetloom</span>
          {open && (
            <span className="hidden min-w-0 truncate border-l border-line pl-3 font-mono text-sm text-muted sm:block">
              {open.report.capture.file}
            </span>
          )}
          <div className="ml-auto flex items-center gap-2">
            {open && (
              <Button disabled={loading} onClick={() => picker.current?.click()}>
                <FileArrowUpIcon weight="duotone" size={18} aria-hidden />
                Open
              </Button>
            )}
            <Button variant="quiet" size="icon" aria-label={theme === "dark" ? "Use light colours" : "Use dark colours"} onClick={toggle}>
              {theme === "dark" ? <SunIcon weight="duotone" size={20} /> : <MoonStarsIcon weight="duotone" size={20} />}
            </Button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-7xl px-4 py-4 sm:px-6">
        {open ? (
          <>
            {error && (
              <p role="alert" className="mb-3 flex items-start gap-2 rounded-lg border border-critical px-3 py-2 text-sm text-critical">
                <WarningIcon weight="duotone" size={18} aria-hidden className="mt-0.5 shrink-0" />
                {error}
              </p>
            )}
            {open.synthetic && <p className="mb-2 px-1 text-sm text-muted">Synthetic sample. All hosts and traffic were generated by packetloom-synth.</p>}
            <ReportView key={open.key} report={open.report} />
          </>
        ) : (
          <Welcome loading={loading} dragging={dragging} error={error} onChoose={() => picker.current?.click()} onSample={openSample} />
        )}
      </main>
    </div>
  );
}
