import { CircleNotchIcon, FileArrowUpIcon, FlaskIcon, WarningIcon } from "@phosphor-icons/react";
import { Cloth } from "@/components/cloth";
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
  const StateIcon = loading ? CircleNotchIcon : FileArrowUpIcon;
  return (
    <main className="relative grid min-h-dvh place-items-center overflow-hidden px-4 py-20">
      <Cloth className="absolute inset-0" />
      <div className={cn("patch relative w-full max-w-2xl px-6 py-12 text-center transition-colors sm:px-14", dragging ? "bg-saffron text-[#2b211c]" : "bg-linen-pale")}>
        <img src="./logo.svg" alt="" className="mx-auto size-20" />
        <p className="mt-3 font-stitch text-3xl leading-none">Packetloom</p>
        <h1 className="mt-6 font-stitch text-5xl leading-[0.95] text-balance sm:text-6xl">Untangle every thread on the wire</h1>
        <p className="mx-auto mt-5 max-w-[46ch] text-lg text-pretty">
          Packetloom turns a capture file into flows, lookups and findings you can check. Make a report, then open it here.
        </p>
        <code className="mt-6 block border-y-2 border-dashed border-weft py-3 font-mono text-sm break-words">
          <span className="whitespace-nowrap">packetloom analyze capture.pcapng</span>{" "}
          <span className="whitespace-nowrap">--json report.json</span>
        </code>
        <p role="status" className="mt-7 flex items-center justify-center gap-2 text-xl font-bold">
          <StateIcon weight="duotone" size={28} aria-hidden className={cn(loading && "animate-spin")} />
          {loading ? "Reading the report" : "Drop report.json here"}
        </p>
        <p>The file is read in this browser and never sent anywhere.</p>
        <div className="mt-6 flex flex-wrap justify-center gap-3">
          <Button variant="solid" disabled={loading} onClick={onChoose}>
            Choose a file
          </Button>
          <Button disabled={loading} onClick={onSample}>
            <FlaskIcon weight="duotone" size={20} aria-hidden />
            Open synthetic sample
          </Button>
        </div>
        {error && (
          <p role="alert" className="mt-6 flex items-start justify-center gap-2 text-left font-bold text-alarm">
            <WarningIcon weight="duotone" size={20} aria-hidden className="mt-0.5 shrink-0" />
            {error}
          </p>
        )}
      </div>
    </main>
  );
}
