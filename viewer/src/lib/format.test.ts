import { describe, expect, it } from "vitest";
import { formatBytes, formatClock, formatDate, formatDuration, formatEndpoint, formatEvidence, humanise } from "./format";

describe("formatting", () => {
  it("scales bytes", () => {
    expect([0, 999, 1500, 25_000, 7_008_316].map(formatBytes)).toEqual(["0 B", "999 B", "1.5 KB", "25 KB", "7.0 MB"]);
  });

  it("chooses a readable duration", () => {
    expect([1500, 250_000, 4_200_000, 125_000_000, 7_260_000_000].map(formatDuration)).toEqual(["1.5 ms", "250 ms", "4.2 s", "2 min 5 s", "2 h 1 min"]);
  });

  it("writes times in UTC and survives absurd ones", () => {
    expect(formatClock(1_767_225_600_000_000)).toBe("00:00:00");
    expect(formatDate(1_767_225_600_000_000)).toBe("2026-01-01 00:00:00 UTC");
    expect(formatClock(9e18)).toBe("unknown time");
  });

  it("brackets ipv6 and hides port zero", () => {
    expect(formatEndpoint("2001:db8::1", 53)).toBe("[2001:db8::1]:53");
    expect(formatEndpoint("192.0.2.1", 0)).toBe("192.0.2.1");
  });

  it("describes evidence", () => {
    expect(formatEvidence(0.0123, "ratio")).toBe("1.2%");
    expect(formatEvidence(1024, "")).toBe("1,024");
    expect(formatEvidence(58.4978, "s")).toBe("58.50 s");
    expect(formatEvidence(null, "s")).toBe("unknown");
    expect(humanise("txt_or_null_share")).toBe("TXT or NULL share");
    expect(humanise("distinct_names")).toBe("Distinct names");
  });
});
