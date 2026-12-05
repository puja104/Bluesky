import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "../App";
import { fakeApi, respond } from "../test/fakeApi";
import { overview, summary } from "../test/fixtures";
import { DashboardPage } from "./DashboardPage";

afterEach(() => vi.unstubAllGlobals());

function renderAt(path: string, element = <App />) {
  return render(<MemoryRouter initialEntries={[path]}>{element}</MemoryRouter>);
}

describe("DashboardPage", () => {
  it("shows the key figures, the exploited warning and what to fix first", async () => {
    fakeApi({ "GET /overview": overview, "GET /risk/summary": summary });
    renderAt("/", <DashboardPage />);

    expect(await screen.findByRole("heading", { name: "Security dashboard" })).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("2 open findings are being actively exploited");
    const kpis = screen.getByRole("region", { name: "Key figures" });
    expect(within(kpis).getByText("0 of 8")).toBeInTheDocument();
    expect(within(kpis).getByText("6 never scanned and assessed")).toBeInTheDocument();

    const fixFirst = screen.getByRole("region", { name: "Fix first" });
    const row = within(fixFirst).getByRole("link", { name: "CVE-2021-41773" }).closest("tr")!;
    expect(row).toHaveTextContent("Critical");
    expect(row).toHaveTextContent("Actively exploited");
    expect(within(row).getByText("Demo")).toBeInTheDocument();
  });

  it("offers every chart as a table", async () => {
    fakeApi({ "GET /overview": overview, "GET /risk/summary": summary });
    renderAt("/", <DashboardPage />);

    const chart = (await screen.findByRole("heading", { name: "Open findings by risk level" })).closest(
      "figure",
    )!;
    await userEvent.click(within(chart).getByRole("button", { name: "Show table" }));
    const rows = within(chart).getAllByRole("row").map((r) => r.textContent);
    expect(rows).toEqual(["Risk levelFindings", "Critical3", "High2", "Medium1", "Low0"]);
  });

  it("guides a new user when there is no data", async () => {
    fakeApi({
      "GET /overview": { ...overview, assets_total: 0, demo_data_present: false },
      "GET /risk/summary": { ...summary, assets_total: 0 },
    });
    renderAt("/", <DashboardPage />);
    expect(await screen.findByRole("heading", { name: "Welcome to SecureStart" })).toBeInTheDocument();
  });

  it("shows the API's error with a retry", async () => {
    fakeApi({ "GET /overview": overview, "GET /risk/summary": respond(500, { detail: "An internal error occurred." }) });
    renderAt("/", <DashboardPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("An internal error occurred.");
    expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
  });
});

describe("demo banner", () => {
  it("appears whenever demo data exists", async () => {
    fakeApi({ "GET /overview": overview, "GET /risk/summary": summary });
    renderAt("/");
    expect(await screen.findByText("Demo data present.")).toBeInTheDocument();
  });

  it("is absent with only real data", async () => {
    fakeApi({ "GET /overview": { ...overview, demo_data_present: false }, "GET /risk/summary": summary });
    renderAt("/");
    await screen.findByRole("heading", { name: "Security dashboard" });
    expect(screen.queryByText("Demo data present.")).not.toBeInTheDocument();
  });
});
