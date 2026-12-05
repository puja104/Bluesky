import { describe, expect, it } from "vitest";

import { niceMax } from "./components/LevelBarChart";
import { hostLabel, levelLabel, safeUrl } from "./format";

describe("safeUrl", () => {
  it("allows http and https links only", () => {
    expect(safeUrl("https://nvd.nist.gov/vuln/detail/CVE-2024-6387")).toBe(
      "https://nvd.nist.gov/vuln/detail/CVE-2024-6387",
    );
    expect(safeUrl("javascript:alert(1)")).toBeNull();
    expect(safeUrl("data:text/html,hi")).toBeNull();
    expect(safeUrl("not a url")).toBeNull();
  });
});

describe("labels", () => {
  it("names every level in words", () => {
    expect(levelLabel("critical")).toBe("Critical");
    expect(levelLabel("not_assessed")).toBe("Not assessed");
    expect(levelLabel("none")).toBe("No open findings");
  });

  it("shows the hostname with the IP address", () => {
    expect(hostLabel("demo-web.example", "192.0.2.20")).toBe("demo-web.example (192.0.2.20)");
    expect(hostLabel(null, "192.0.2.20")).toBe("192.0.2.20");
  });
});

describe("niceMax", () => {
  it("rounds the axis up to a clean number", () => {
    expect(niceMax(0)).toBe(1);
    expect(niceMax(3)).toBe(5);
    expect(niceMax(14)).toBe(20);
    expect(niceMax(20)).toBe(20);
    expect(niceMax(130)).toBe(200);
  });
});
