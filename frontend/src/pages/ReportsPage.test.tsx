import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { fakeApi } from "../test/fakeApi";
import { overview } from "../test/fixtures";
import { ReportsPage, reportUrl } from "./ReportsPage";

afterEach(() => vi.unstubAllGlobals());

describe("reportUrl", () => {
  it("leaves demo data out unless asked and encodes the name", () => {
    expect(reportUrl("pdf", false, "")).toBe("/api/v1/reports/security?format=pdf");
    expect(reportUrl("csv", true, " Smith & Co ")).toBe(
      "/api/v1/reports/security?format=csv&include_demo=true&organisation=Smith+%26+Co",
    );
  });
});

describe("ReportsPage", () => {
  it("offers demo data only as an explicit choice", async () => {
    fakeApi({ "GET /overview": overview });
    render(
      <MemoryRouter>
        <ReportsPage />
      </MemoryRouter>,
    );

    const checkbox = await screen.findByLabelText(/Include demo data/);
    expect(checkbox).not.toBeChecked();
    expect(screen.getByText(/no real data yet/)).toBeInTheDocument();
    const pdf = screen.getByRole("link", { name: "Download PDF" });
    expect(pdf).toHaveAttribute("href", "/api/v1/reports/security?format=pdf");

    await userEvent.click(checkbox);
    await userEvent.type(screen.getByLabelText(/Organisation name/), "Example Ltd");
    expect(pdf).toHaveAttribute(
      "href",
      "/api/v1/reports/security?format=pdf&include_demo=true&organisation=Example+Ltd",
    );
    expect(screen.queryByText(/no real data yet/)).not.toBeInTheDocument();
  });

  it("does not mention demo data when there is none", async () => {
    fakeApi({
      "GET /overview": {
        ...overview,
        demo_data_present: false,
        assets_by_source: { ...overview.assets_by_source, demo: 0, scan: 8 },
      },
    });
    render(
      <MemoryRouter>
        <ReportsPage />
      </MemoryRouter>,
    );
    await screen.findByRole("link", { name: "Download CSV" });
    expect(screen.queryByLabelText(/Include demo data/)).not.toBeInTheDocument();
  });
});
