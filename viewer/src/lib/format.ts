const byteUnits = ["B", "KB", "MB", "GB", "TB"];
const whole = new Intl.NumberFormat("en-GB");
const compact = new Intl.NumberFormat("en-GB", { notation: "compact", maximumFractionDigits: 1 });

export function formatCount(value: number): string {
  return whole.format(value);
}

export function formatCompact(value: number): string {
  return value < 10_000 ? whole.format(value) : compact.format(value);
}

export function formatBytes(value: number): string {
  let unit = 0;
  let amount = value;
  while (amount >= 1000 && unit < byteUnits.length - 1) {
    amount /= 1000;
    unit += 1;
  }
  return `${unit === 0 ? amount : amount.toFixed(amount < 10 ? 1 : 0)} ${byteUnits[unit]}`;
}

export function formatDuration(microseconds: number): string {
  const seconds = microseconds / 1_000_000;
  if (seconds < 1) {
    return `${(seconds * 1000).toFixed(seconds < 0.01 ? 1 : 0)} ms`;
  }
  if (seconds < 60) {
    return `${seconds.toFixed(1)} s`;
  }
  const total = Math.round(seconds);
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const rest = total % 60;
  return hours > 0 ? `${hours} h ${minutes} min` : `${minutes} min ${rest} s`;
}

export function formatClock(microseconds: number): string {
  const date = new Date(microseconds / 1000);
  return Number.isNaN(date.getTime()) ? "unknown time" : date.toISOString().slice(11, 19);
}

export function formatDate(microseconds: number): string {
  const date = new Date(microseconds / 1000);
  return Number.isNaN(date.getTime()) ? "unknown date" : `${date.toISOString().slice(0, 19).replace("T", " ")} UTC`;
}

export function formatEndpoint(address: string, port: number): string {
  if (port === 0) {
    return address;
  }
  return address.includes(":") ? `[${address}]:${port}` : `${address}:${port}`;
}

const labels: Record<string, string> = {
  syns_in_window: "SYNs in window",
  syns_total: "SYNs in total",
  txt_or_null_share: "TXT or NULL share",
  other_ip: "Other IP",
  non_ip: "Not IP",
  tcp: "TCP",
  udp: "UDP",
  icmp: "ICMP",
  icmpv6: "ICMPv6",
  arp: "ARP",
};

export function humanise(name: string): string {
  const label = labels[name];
  if (label !== undefined) {
    return label;
  }
  const words = name.replaceAll("_", " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export function formatEvidence(value: number | null, unit: string): string {
  if (value === null) {
    return "unknown";
  }
  if (unit === "ratio") {
    return `${(value * 100).toFixed(1)}%`;
  }
  if (unit === "bytes") {
    return formatBytes(Math.round(value));
  }
  const number = Number.isInteger(value) ? formatCount(value) : value.toFixed(2);
  return unit === "" ? number : `${number} ${unit}`;
}
