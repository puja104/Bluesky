import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { fakeApi } from "../test/fakeApi";
import { findingRisk } from "../test/fixtures";
import { FindingDetailPage } from "./FindingDetailPage";

afterEach(() => vi.unstubAllGlobals());

function renderPage() {
  return render(
    <MemoryRouter initialEntries={["/findings/3"]}>
      <Routes>
        <Route path="/findings/:id" element={<FindingDetailPage />} />
      </Routes>
    </MemoryRouter>,
  );
}

describe("FindingDetailPage", () => {
  it("explains the risk and marks demo findings", async () => {
    fakeApi({ "GET /findings/3/risk": findingRisk });
    renderPage();

    expect(await screen.findByRole("heading", { name: "CVE-2024-6387" })).toBeInTheDocument();
    expect(screen.getByText("Demonstration finding.")).toBeInTheDocument();
    expect(screen.getByText("94.7")).toBeInTheDocument();
    expect(screen.getByText("x1.25")).toBeInTheDocument();
    expect(screen.getByText(/rated high by NVD/)).toBeInTheDocument();
  });

  it("never renders unsafe links", async () => {
    fakeApi({ "GET /findings/3/risk": findingRisk });
    renderPage();
    await screen.findByRole("heading", { name: "CVE-2024-6387" });

    const hrefs = screen.getAllByRole("link").map((a) => a.getAttribute("href"));
    expect(hrefs).toContain("https://www.openssh.com/txt/release-9.8");
    expect(hrefs.some((h) => h?.startsWith("javascript:"))).toBe(false);
    const external = screen.getByRole("link", { name: "https://www.openssh.com/txt/release-9.8" });
    expect(external).toHaveAttribute("rel", "noopener noreferrer");
  });

  it("requires a reason before accepting a risk", async () => {
    const fetch = fakeApi({
      "GET /findings/3/risk": findingRisk,
      "PATCH /findings/3": { ...findingRisk.finding, status: "accepted_risk" },
    });
    renderPage();
    await screen.findByRole("heading", { name: "CVE-2024-6387" });

    await userEvent.selectOptions(screen.getByLabelText("Change status"), "accepted_risk");
    await userEvent.click(screen.getByRole("button", { name: "Save status" }));
    expect(screen.getByRole("alert")).toHaveTextContent("Explain why");
    expect(fetch.mock.calls.some(([, init]) => init?.method === "PATCH")).toBe(false);

    await userEvent.type(screen.getByLabelText(/Note/), "Port 22 is only reachable over the VPN.");
    await userEvent.click(screen.getByRole("button", { name: "Save status" }));
    const patch = fetch.mock.calls.find(([, init]) => init?.method === "PATCH");
    expect(JSON.parse(String(patch?.[1]?.body))).toEqual({
      status: "accepted_risk",
      status_note: "Port 22 is only reachable over the VPN.",
    });
  });
});
