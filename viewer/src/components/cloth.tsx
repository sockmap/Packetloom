import { useId } from "react";

const cell = 9;
const tile = cell * 2;

interface Stripe {
  at: number;
  threads: number;
  colour: string;
}

const warpStripes: Stripe[] = [
  { at: 4, threads: 6, colour: "fill-dye" },
  { at: 12, threads: 2, colour: "fill-saffron" },
  { at: 52, threads: 2, colour: "fill-dye" },
  { at: 96, threads: 2, colour: "fill-saffron" },
  { at: 100, threads: 10, colour: "fill-dye" },
  { at: 148, threads: 4, colour: "fill-dye" },
  { at: 190, threads: 6, colour: "fill-dye" },
  { at: 198, threads: 2, colour: "fill-saffron" },
];

const weftStripes: Stripe[] = [
  { at: 6, threads: 6, colour: "fill-dye" },
  { at: 14, threads: 2, colour: "fill-saffron" },
  { at: 56, threads: 2, colour: "fill-dye" },
  { at: 82, threads: 6, colour: "fill-dye" },
  { at: 90, threads: 2, colour: "fill-saffron" },
];

function Threads({ id, colour, vertical }: { id: string; colour: string; vertical: boolean }) {
  const offset = vertical ? 0 : cell;
  return (
    <pattern id={id} width={tile} height={tile} patternUnits="userSpaceOnUse">
      {[0, cell].map((step) => (
        <rect
          key={step}
          x={vertical ? step + 0.75 : (step + offset) % tile}
          y={vertical ? step : step + 0.75}
          width={vertical ? cell - 1.5 : cell}
          height={vertical ? cell : cell - 1.5}
          className={colour}
        />
      ))}
    </pattern>
  );
}

export function Cloth({ className }: { className?: string }) {
  const id = useId();
  const colours = ["fill-dye", "fill-saffron"];
  return (
    <svg aria-hidden className={className} width="100%" height="100%">
      <defs>
        <Threads id={`${id}warp`} colour="fill-warp-thread" vertical />
        <Threads id={`${id}weft`} colour="fill-weft-thread" vertical={false} />
        {colours.map((colour) => (
          <Threads key={colour} id={`${id}warp${colour}`} colour={colour} vertical />
        ))}
        {colours.map((colour) => (
          <Threads key={colour} id={`${id}weft${colour}`} colour={colour} vertical={false} />
        ))}
      </defs>
      <rect width="100%" height="100%" className="fill-linen-deep" />
      <rect width="100%" height="100%" fill={`url(#${id}warp)`} />
      <rect width="100%" height="100%" fill={`url(#${id}weft)`} />
      {warpStripes.map(({ at, threads, colour }) => (
        <rect key={at} x={at * cell} width={threads * cell} height="100%" fill={`url(#${id}warp${colour})`} />
      ))}
      {weftStripes.map(({ at, threads, colour }) => (
        <rect key={at} y={at * cell} height={threads * cell} width="100%" fill={`url(#${id}weft${colour})`} />
      ))}
    </svg>
  );
}
