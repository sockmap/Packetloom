import { z } from "zod";

const count = z.number().int().nonnegative();
const time = z.number().int();

const stream = z.object({
  delivered_bytes: count,
  retransmitted_bytes: count,
  conflicting_bytes: count,
  out_of_order_segments: count,
  rejected_segments: count,
  gaps: count,
  missing_bytes: count,
});

const side = z.object({
  address: z.string(),
  port: count,
  packets: count,
  bytes: count,
  payload_bytes: count,
  stream: stream.optional(),
});

const flow = z.object({
  id: count,
  transport: z.string(),
  state: z.string(),
  application: z.string(),
  first_us: time,
  last_us: time,
  client: side,
  server: side,
  tls: z
    .object({
      server_name: z.string(),
      alpn: z.array(z.string()),
      highest_version: z.string(),
      cipher_suites: count,
      encrypted_client_hello: z.boolean(),
    })
    .optional(),
});

const evidence = z.object({
  name: z.string(),
  value: z.number().nullable(),
  threshold: z.number().nullable(),
  limit: z.enum(["at_least", "at_most"]).nullable(),
  unit: z.string(),
});

const finding = z.object({
  id: z.string(),
  kind: z.string(),
  severity: z.enum(["critical", "high", "medium", "low"]),
  title: z.string(),
  summary: z.string(),
  source: z.string(),
  target: z.string(),
  first_us: time,
  last_us: time,
  evidence: z.array(evidence),
  samples: z.array(z.string()),
  flow_count: count,
  flow_ids: z.array(count),
});

const lookup = z.object({
  flow_id: count,
  transport: z.string(),
  client: z.string(),
  server: z.string(),
  id: count,
  name: z.string(),
  type: z.string(),
  query_us: time.nullable(),
  response_us: time.nullable(),
  response_code: z.string(),
  answers: z.array(z.object({ name: z.string(), type: z.string(), ttl: count, data: z.string() })),
});

const reportSchema = z.object({
  schema: z.literal("packetloom/1"),
  capture: z.object({
    file: z.string(),
    format: z.string(),
    file_bytes: count,
    packets: count,
    wire_bytes: count,
    first_us: time,
    last_us: time,
    vlan_packets: count,
    fragments: count,
    bad_header_checksums: count,
    untracked_packets: count,
  }),
  protocols: z.array(z.object({ name: z.string(), packets: count, bytes: count })),
  issues: z.array(z.object({ offset: count, message: z.string() })),
  decode_problems: z.array(z.object({ name: z.string(), packets: count })),
  timeline: z.object({
    start_us: time,
    bucket_us: z.number().nonnegative(),
    buckets: z.array(z.object({ packets: count, tcp: count, udp: count, other: count })).max(1000),
  }),
  hosts: z.array(
    z.object({
      address: z.string(),
      sent_packets: count,
      sent_bytes: count,
      received_packets: count,
      received_bytes: count,
    }),
  ),
  findings: z.array(finding),
  flows: z.array(flow),
  dns: z.array(lookup),
  totals: z.object({ hosts: count, flows: count, dns: count, findings: count }),
});

export type Report = z.infer<typeof reportSchema>;
export type Flow = Report["flows"][number];
export type FlowSide = Flow["client"];
export type Finding = Report["findings"][number];
export type Evidence = Finding["evidence"][number];
export type Severity = Finding["severity"];
export type Lookup = Report["dns"][number];
export type Host = Report["hosts"][number];
export type Bucket = Report["timeline"]["buckets"][number];

export class ReportError extends Error {}

const largestReport = 256 * 1024 * 1024;

export function parseReport(text: string): Report {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new ReportError("This file is not JSON. Choose the file written by packetloom analyze --json.");
  }
  return checkReport(data);
}

export function checkReport(data: unknown): Report {
  if (typeof data !== "object" || data === null || !("schema" in data)) {
    throw new ReportError("This JSON file is not a Packetloom report.");
  }
  if (data.schema !== "packetloom/1") {
    throw new ReportError(`This viewer reads packetloom/1 reports, but the file says ${String(data.schema).slice(0, 40)}.`);
  }
  const result = reportSchema.safeParse(data);
  if (!result.success) {
    const problem = result.error.issues[0];
    const place = problem?.path.join(".") || "the top level";
    throw new ReportError(`The report is damaged at ${place}. Run packetloom analyze again.`);
  }
  return result.data;
}

export async function readReportFile(file: File): Promise<Report> {
  if (file.size === 0) {
    throw new ReportError("This file is empty.");
  }
  if (file.size > largestReport) {
    throw new ReportError("This report is over 256 MB. Use --report-flows and --report-dns to write a smaller one.");
  }
  return parseReport(await file.text());
}
