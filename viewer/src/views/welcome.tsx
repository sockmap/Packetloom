import { CircleNotchIcon, FileArrowUpIcon, FlaskIcon, WarningIcon } from "@phosphor-icons/react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/cn";

interface WelcomeProps {
  loading: boolean;
  dragging: boolean;
  error: string | null;
  onChoose: () => void;
  onSample: () => void;
}

export function Welcome({ loading, dragging, error, onChoose, onSample }: WelcomeProps) {
  return (
    <div className="mx-auto grid max-w-5xl gap-10 py-10 lg:grid-cols-[1fr_1.1fr] lg:items-center lg:py-20">
      <div className="min-w-0">
        <h1 className="text-4xl font-semibold tracking-tight text-balance sm:text-5xl">Untangle every thread on the wire</h1>
        <p className="mt-4 max-w-[52ch] text-lg text-pretty text-muted">
          Packetloom turns a capture file into flows, lookups and findings you can check. Make a report, then open it here.
        </p>
        <code className="mt-6 block overflow-x-auto rounded-lg bg-raised px-4 py-3 font-mono text-sm whitespace-nowrap">
          packetloom analyze capture.pcapng --json report.json
        </code>
      </div>
      <div
        className={cn(
          "min-w-0 rounded-2xl border-2 border-dashed bg-surface px-6 py-12 text-center transition-colors",
          dragging ? "border-link bg-raised" : "border-line",
        )}
      >
        {loading ? (
          <CircleNotchIcon weight="duotone" size={44} aria-hidden className="mx-auto animate-spin text-link" />
        ) : (
          <FileArrowUpIcon weight="duotone" size={44} aria-hidden className="mx-auto text-link" />
        )}
        <p role="status" className="mt-4 text-lg font-medium">
          {loading ? "Reading the report" : "Drop report.json here"}
        </p>
        <p className="mt-1 text-sm text-muted">The file is read in this browser and never sent anywhere.</p>
        <div className="mt-6 flex flex-wrap justify-center gap-2">
          <Button variant="solid" disabled={loading} onClick={onChoose}>
            Choose a file
          </Button>
          <Button disabled={loading} onClick={onSample}>
            <FlaskIcon weight="duotone" size={18} aria-hidden />
            Open synthetic sample
          </Button>
        </div>
        {error && (
          <p role="alert" className="mt-6 flex items-start justify-center gap-2 text-left text-sm text-critical">
            <WarningIcon weight="duotone" size={18} aria-hidden className="mt-0.5 shrink-0" />
            {error}
          </p>
        )}
      </div>
    </div>
  );
}
