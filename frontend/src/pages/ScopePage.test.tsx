import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { fakeApi, respond } from "../test/fakeApi";
import { ScopePage } from "./ScopePage";

afterEach(() => vi.unstubAllGlobals());

describe("ScopePage", () => {
  it("requires explicit confirmation of authorization", async () => {
    const fetch = fakeApi({ "GET /scope": [], "POST /scope": respond(201, { id: 1 }) });
    render(
      <MemoryRouter>
        <ScopePage />
      </MemoryRouter>,
    );
    await screen.findByText("No networks authorized yet.");

    await userEvent.type(screen.getByLabelText("Name"), "Office LAN");
    await userEvent.type(screen.getByLabelText("Network (IP or CIDR)"), "192.168.1.0/24");
    await userEvent.type(screen.getByLabelText("Authorized by"), "Office manager");
    await userEvent.click(screen.getByRole("button", { name: "Add network" }));
    expect(screen.getByRole("alert")).toHaveTextContent("Confirm that you have permission");
    expect(fetch.mock.calls.some(([, init]) => init?.method === "POST")).toBe(false);

    await userEvent.click(screen.getByLabelText(/I confirm I own this network/));
    await userEvent.click(screen.getByRole("button", { name: "Add network" }));
    const post = fetch.mock.calls.find(([, init]) => init?.method === "POST");
    expect(JSON.parse(String(post?.[1]?.body))).toMatchObject({
      cidr: "192.168.1.0/24",
      authorization_confirmed: true,
    });
  });
});
