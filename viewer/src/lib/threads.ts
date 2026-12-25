import type { Bucket, Flow, Report } from "./report";

export interface Thread {
  key: string;
  client: string;
  server: string;
  bytes: number;
  flows: Flow[];
}

export function groupThreads(flows: Flow[], limit: number): Thread[] {
  const threads = new Map<string, Thread>();
  for (const flow of flows) {
    const key = `${flow.client.address} ${flow.server.address}`;
    const thread = threads.get(key) ?? { key, client: flow.client.address, server: flow.server.address, bytes: 0, flows: [] };
    thread.bytes += flow.client.bytes + flow.server.bytes;
    thread.flows.push(flow);
    threads.set(key, thread);
  }
  return [...threads.values()].sort((a, b) => b.bytes - a.bytes).slice(0, limit);
}

export interface Span {
  left: number;
  width: number;
}

export function placeSpan(first: number, last: number, capture: Report["capture"]): Span {
  const length = Math.max(1, capture.last_us - capture.first_us);
  const left = Math.min(100, Math.max(0, ((first - capture.first_us) / length) * 100));
  const right = Math.min(100, Math.max(left, ((last - capture.first_us) / length) * 100));
  return { left, width: right - left };
}

export interface TimedBucket extends Bucket {
  startUs: number;
  endUs: number;
}

export function mergeBuckets(timeline: Report["timeline"], limit: number): TimedBucket[] {
  const factor = Math.max(1, Math.ceil(timeline.buckets.length / Math.max(1, limit)));
  const merged: TimedBucket[] = [];
  timeline.buckets.forEach((bucket, index) => {
    const slot = Math.floor(index / factor);
    const startUs = timeline.start_us + index * timeline.bucket_us;
    const current = merged[slot];
    if (current === undefined) {
      merged.push({ ...bucket, startUs, endUs: startUs + timeline.bucket_us });
      return;
    }
    current.packets += bucket.packets;
    current.tcp += bucket.tcp;
    current.udp += bucket.udp;
    current.other += bucket.other;
    current.endUs = startUs + timeline.bucket_us;
  });
  return merged;
}

export function niceCeiling(value: number): number {
  if (value <= 0) {
    return 1;
  }
  const power = 10 ** Math.floor(Math.log10(value));
  const step = [1, 2, 4, 5, 10].find((candidate) => candidate * power >= value) ?? 10;
  return step * power;
}
