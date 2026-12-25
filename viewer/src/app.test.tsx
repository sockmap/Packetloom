import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import sample from "@/sample/incident-day.json";
import { App } from "./app";

afterEach(cleanup);

async function openReport(data: unknown) {
  render(<App />);
  const file = new File([JSON.stringify(data)], "report.json", { type: "application/json" });
  fireEvent.change(screen.getByLabelText("Report file"), { target: { files: [file] } });
  await screen.findByRole("tablist");
}

const empty = {
  ...sample,
  capture: { ...sample.capture, packets: 0 },
  protocols: [],
  timeline: { start_us: 0, bucket_us: 0, buckets: [] },
  hosts: [],
  findings: [],
  flows: [],
  dns: [],
  totals: { hosts: 0, flows: 0, dns: 0, findings: 0 },
};

describe("the viewer", () => {
  it("explains a bad file and stays usable", async () => {
    render(<App />);
    fireEvent.change(screen.getByLabelText("Report file"), { target: { files: [new File(["nope"], "report.json")] } });
    expect((await screen.findByRole("alert")).textContent).toMatch(/not JSON/);
    expect(screen.getByRole("button", { name: "Choose a file" })).toBeDefined();
  });

  it("goes from a finding to its flows and back to all flows", async () => {
    await openReport(sample);
    fireEvent.click(screen.getByRole("tab", { name: /Findings/ }));
    fireEvent.click(within(screen.getByRole("list", { name: "Findings" })).getByRole("button", { name: /Beaconing/ }));
    expect(screen.getByRole("article").textContent).toContain("203.0.113.200:8443");
    fireEvent.click(screen.getByRole("button", { name: "Show 19 of 19 flows" }));
    expect(screen.getByText("19 flows")).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: "Clear" }));
    expect(screen.getByText(`${sample.flows.length} flows`)).toBeDefined();
  });

  it("searches flows by server name", async () => {
    await openReport(sample);
    fireEvent.click(screen.getByRole("tab", { name: "Flows" }));
    fireEvent.change(screen.getByLabelText("Search flows"), { target: { value: "status.example" } });
    expect(screen.getByText("19 flows")).toBeDefined();
    fireEvent.change(screen.getByLabelText("Search flows"), { target: { value: "nothing like this" } });
    expect(screen.getByText("No flow matches these filters.")).toBeDefined();
  });

  it("moves between tabs with the keyboard", async () => {
    await openReport(sample);
    fireEvent.keyDown(screen.getByRole("tab", { name: "Overview" }), { key: "ArrowLeft" });
    expect(screen.getByRole("tab", { name: "Hosts" }).getAttribute("aria-selected")).toBe("true");
  });

  it("has an empty state in every section", async () => {
    await openReport(empty);
    expect(screen.getByText("This capture holds no packets.")).toBeDefined();
    for (const [tab, text] of [
      [/Findings/, /No detector reached its limits/],
      ["Flows", /No flow matches/],
      ["DNS", /no DNS traffic/],
      ["Hosts", /no IP traffic/],
    ] as const) {
      fireEvent.click(screen.getByRole("tab", { name: tab }));
      expect(screen.getByText(text)).toBeDefined();
    }
  });
});
