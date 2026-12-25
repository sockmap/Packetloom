import assert from "node:assert/strict";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { preview } from "vite";

const folder = fileURLToPath(new URL("../test-results/", import.meta.url));
const root = fileURLToPath(new URL("..", import.meta.url));
const reportPath = process.argv[2] ?? fileURLToPath(new URL("../src/sample/incident-day.json", import.meta.url));
const expected = JSON.parse(await readFile(reportPath, "utf8"));
const problems = [];
const sections = ["Overview", "Findings", "Flows", "DNS", "Hosts"];

function watch(page, origin) {
  page.on("console", (message) => ["error", "warning"].includes(message.type()) && problems.push(message.text()));
  page.on("pageerror", (error) => problems.push(error.message));
  page.on("request", (request) => {
    if (!request.url().startsWith(origin) && !request.url().startsWith("data:")) {
      problems.push(`outside request to ${request.url()}`);
    }
  });
}

async function assertFits(page, name) {
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  assert.equal(overflow, 0, `${name} scrolls sideways by ${overflow}px`);
}

async function photograph(page, path, whole) {
  const viewport = page.viewportSize();
  if (whole) {
    const height = await page.evaluate(() => document.documentElement.scrollHeight);
    await page.setViewportSize({ ...viewport, height });
  }
  await page.screenshot({ path });
  await page.setViewportSize(viewport);
}

async function visitSections(page, prefix) {
  for (const section of sections) {
    await page.getByRole("tab", { name: section }).click();
    await page.waitForTimeout(600);
    await assertFits(page, `${prefix} ${section}`);
    await photograph(page, `${folder}${prefix}-${section.toLowerCase()}.png`, section === "Overview");
  }
}

async function openReport(page, origin) {
  await page.goto(origin);
  await page.getByLabel("Report file").setInputFiles(reportPath);
  await page.getByRole("tablist").waitFor();
}

async function checkDesktop(browser, origin) {
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, colorScheme: "light" });
  watch(page, origin);
  await page.goto(origin);
  await page.screenshot({ path: `${folder}desktop-welcome.png` });
  const broken = `${folder}broken.json`;
  await writeFile(broken, '{"schema":"packetloom/1","capture":{}}');
  await page.getByLabel("Report file").setInputFiles(broken);
  await page.getByRole("alert").getByText("damaged at capture").waitFor();
  await openReport(page, origin);
  await visitSections(page, "desktop");

  await page.getByRole("tab", { name: "Overview" }).click();
  const chart = page.getByRole("img", { name: /Bytes on the wire/ });
  await chart.hover();
  await page.getByText(/\d packets$/).first().waitFor();
  await page.screenshot({ path: `${folder}desktop-tooltip.png` });
  await page.mouse.move(0, 0);
  await chart.focus();
  await page.keyboard.press("ArrowRight");
  await page.getByText(/\d packets$/).first().waitFor();

  await page.getByRole("tab", { name: "Overview" }).focus();
  await page.keyboard.press("ArrowRight");
  assert.equal(await page.getByRole("tab", { name: "Findings" }).getAttribute("aria-selected"), "true");
  if (expected.findings.length > 0) {
    await page.getByRole("button", { name: /^Show \d/ }).click();
    await page.getByText(/Only flows from the finding/).waitFor();
    await page.locator("#report-panel li button").first().click();
    await page.getByRole("heading", { name: "From the client" }).waitFor();
    await page.screenshot({ path: `${folder}desktop-finding-flows.png` });
  }
  await page.getByRole("button", { name: "Use dark colours" }).click();
  await page.getByRole("tab", { name: "Overview" }).click();
  await page.waitForTimeout(600);
  await page.screenshot({ path: `${folder}dark-overview.png` });
  await page.getByRole("tab", { name: "Findings" }).click();
  await page.screenshot({ path: `${folder}dark-findings.png` });
  await page.close();
}

async function checkMobile(browser, origin) {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, reducedMotion: "reduce", hasTouch: true });
  watch(page, origin);
  await page.goto(origin);
  await assertFits(page, "mobile welcome");
  await page.screenshot({ path: `${folder}mobile-welcome.png` });
  await page.getByRole("button", { name: "Open synthetic sample" }).click();
  await page.getByText(/Synthetic sample/).waitFor();
  await visitSections(page, "mobile");
  await page.getByRole("tab", { name: "Findings" }).click();
  await page.getByRole("button", { name: /^Beaconing/ }).click();
  await page.waitForTimeout(300);
  const top = await page.getByRole("heading", { name: "Beaconing" }).evaluate((element) => element.getBoundingClientRect().top);
  assert.ok(top >= 0 && top < 200, `the chosen finding is at ${top}px`);
  await page.close();
}

await mkdir(folder, { recursive: true });
const server = await preview({ root, logLevel: "error", preview: { port: 41201, strictPort: true, host: "127.0.0.1" } });
const browser = await chromium.launch({ channel: "msedge", headless: true });
try {
  const origin = "http://127.0.0.1:41201/";
  await checkDesktop(browser, origin);
  await checkMobile(browser, origin);
  assert.deepEqual(problems, []);
  process.stdout.write(`browser checks passed, screenshots in test-results\n`);
} finally {
  await browser.close();
  await server.close();
}
