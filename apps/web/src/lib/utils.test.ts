import { describe, expect, it } from "vitest";
import { formatBytes, formatDuration, initials, titleCase } from "@/lib/utils";

describe("formatting helpers", () => {
  it("formats durations at useful precision", () => {
    expect(formatDuration(950)).toBe("950 ms");
    expect(formatDuration(1500)).toBe("1.5 s");
    expect(formatDuration(65_000)).toBe("1m 5s");
    expect(formatDuration(null)).toBe("—");
  });

  it("formats byte sizes", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.0 MB");
  });

  it("derives initials and titles", () => {
    expect(initials("Alex Operator")).toBe("AO");
    expect(initials(null)).toBe("SD");
    expect(titleCase("network-security")).toBe("Network Security");
  });
});
