import { describe, expect, it } from "vitest";
import sample from "@/sample/incident-day.json";
import { checkReport } from "./report";
import { groupThreads, mergeBuckets, niceCeiling, placeSpan } from "./threads";

const report = checkReport(sample);

describe("threads", () => {
  it("groups flows by the two hosts, busiest first", () => {
    const threads = groupThreads(report.flows, 5);
    expect(threads).toHaveLength(5);
    expect(threads.map((thread) => thread.bytes)).toEqual([...threads.map((thread) => thread.bytes)].sort((a, b) => b - a));
    expect(groupThreads(report.flows, 1e6).reduce((sum, thread) => sum + thread.flows.length, 0)).toBe(report.flows.length);
  });

  it("keeps spans inside the plot", () => {
    const { first_us: first, last_us: last } = report.capture;
    expect(placeSpan(first, last, report.capture)).toEqual({ left: 0, width: 100 });
    expect(placeSpan(first - 5, last + 5, report.capture)).toEqual({ left: 0, width: 100 });
    expect(placeSpan(5, 5, { ...report.capture, first_us: 5, last_us: 5 })).toEqual({ left: 0, width: 0 });
  });

  it("merges buckets without losing bytes", () => {
    const total = (buckets: { tcp: number; packets: number }[]) => buckets.reduce((sum, bucket) => sum + bucket.tcp + bucket.packets, 0);
    const merged = mergeBuckets(report.timeline, 30);
    expect(merged.length).toBeLessThanOrEqual(30);
    expect(total(merged)).toBe(total(report.timeline.buckets));
    expect(mergeBuckets({ start_us: 0, bucket_us: 0, buckets: [] }, 30)).toEqual([]);
  });

  it("rounds the top of the axis up", () => {
    expect([0, 7, 11, 380, 4100].map(niceCeiling)).toEqual([1, 10, 20, 400, 5000]);
  });
});
