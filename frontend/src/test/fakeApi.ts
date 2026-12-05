import { vi } from "vitest";

type Handler = (init: RequestInit | undefined) => { status?: number; body?: unknown };

/** A response with a status code other than 200. */
export function respond(status: number, body?: unknown): Handler {
  return () => ({ status, body });
}

/**
 * Replace fetch with canned API responses, keyed by "METHOD /path" (path
 * without the /api/v1 prefix or query string). A value is returned as the 200
 * body; use ``respond()`` for other statuses. Returns the mock, so tests can
 * check what was sent.
 */
export function fakeApi(routes: Record<string, unknown | Handler>) {
  const mock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), "http://localhost");
    const key = `${init?.method ?? "GET"} ${url.pathname.replace(/^\/api\/v1/, "")}`;
    if (!(key in routes)) {
      return new Response(JSON.stringify({ detail: `No fake for ${key}` }), { status: 404 });
    }
    const route = routes[key];
    const { status = 200, body } =
      typeof route === "function" ? (route as Handler)(init) : { status: 200, body: route };
    return new Response(status === 204 ? null : JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  });
  vi.stubGlobal("fetch", mock);
  return mock;
}
