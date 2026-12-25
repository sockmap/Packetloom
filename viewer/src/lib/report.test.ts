import { describe, expect, it } from "vitest";
import sample from "@/sample/incident-day.json";
import { parseReport, readReportFile, ReportError } from "./report";

describe("reading reports", () => {
  it("accepts the report written by the command line tool", () => {
    const report = parseReport(JSON.stringify(sample));
    expect(report.findings).toHaveLength(6);
    expect(report.flows.length).toBeLessThanOrEqual(report.totals.flows);
  });

  it.each([
    ["not json", "{", /not JSON/],
    ["other json", "[1]", /not a Packetloom report/],
    ["null", "null", /not a Packetloom report/],
    ["another version", '{"schema":"packetloom/9"}', /packetloom\/9/],
    ["missing parts", '{"schema":"packetloom/1"}', /damaged at capture/],
  ])("explains what is wrong with %s", (_, text, message) => {
    expect(() => parseReport(text)).toThrow(ReportError);
    expect(() => parseReport(text)).toThrow(message);
  });

  it("points at the damaged field", () => {
    const damaged = structuredClone(sample) as { flows: { client: { port: unknown } }[] };
    damaged.flows[3]!.client.port = "443";
    expect(() => parseReport(JSON.stringify(damaged))).toThrow(/flows\.3\.client\.port/);
  });

  it("refuses an empty file", async () => {
    await expect(readReportFile(new File([], "report.json"))).rejects.toThrow(/empty/);
  });
});
