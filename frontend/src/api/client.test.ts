import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiError, query, request } from "./client";
import { fakeApi, respond } from "../test/fakeApi";

afterEach(() => vi.unstubAllGlobals());

describe("request", () => {
  it("returns the JSON body", async () => {
    fakeApi({ "GET /overview": { assets_total: 3 } });
    await expect(request("/overview")).resolves.toEqual({ assets_total: 3 });
  });

  it("uses the API's error message", async () => {
    fakeApi({ "POST /scans": respond(422, { detail: "10.0.0.1 is not inside an authorized scope." }) });
    await expect(request("/scans", { method: "POST", body: {} })).rejects.toThrow(
      "10.0.0.1 is not inside an authorized scope.",
    );
  });

  it("turns validation errors into readable text", async () => {
    fakeApi({
      "POST /scope": respond(422, { detail: [{ loc: ["body", "cidr"], msg: "Invalid network" }] }),
    });
    await expect(request("/scope", { method: "POST", body: {} })).rejects.toThrow("cidr: Invalid network");
  });

  it("explains when the backend cannot be reached", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    const error = await request("/overview").catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).message).toMatch(/Cannot reach the SecureStart API/);
  });

  it("sends JSON bodies", async () => {
    const fetch = fakeApi({ "PATCH /findings/1": { id: 1 } });
    await request("/findings/1", { method: "PATCH", body: { status: "resolved" } });
    const init = fetch.mock.calls[0]?.[1];
    expect(init?.body).toBe('{"status":"resolved"}');
    expect(init?.headers).toEqual({ "Content-Type": "application/json" });
  });
});

describe("query", () => {
  it("leaves out empty values and encodes the rest", () => {
    expect(query({ status: "open", search: "", asset_id: undefined, q: "a b" })).toBe("?status=open&q=a+b");
    expect(query({})).toBe("");
  });
});
