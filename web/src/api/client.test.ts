import { http, HttpResponse } from "msw"
import { afterEach, expect, it } from "vitest"
import { apiFetch } from "@/api/client"
import { tokenStore } from "@/auth/tokenStore"
import { server } from "@/test/setup"

const endpoint = "*/api/v1/projects"

afterEach(() => tokenStore.clear())

it("preserves the field details in a structured 422", async () => {
  const details = [{ field: "name", reason: "required" }]
  server.use(http.get(endpoint, () => HttpResponse.json(
    { error: { code: "invalid_request", message: "Check name", details } },
    { status: 422 },
  )))
  tokenStore.set("operator-token")
  await expect(apiFetch("/projects")).rejects.toMatchObject({
    status: 422, code: "invalid_request", message: "Check name", details,
  })
})

it("reports a non-JSON HTTP error without retaining the response text", async () => {
  server.use(http.get(endpoint, () => HttpResponse.html("<p>proxy contents</p>", { status: 502 })))
  tokenStore.set("operator-token")
  const error: unknown = await apiFetch("/projects").catch((reason: unknown) => reason)
  expect(error).toMatchObject({ status: 502, code: "http_502", details: [] })
  expect(String(error)).not.toContain("proxy contents")
  expect(JSON.stringify(error)).not.toContain("proxy contents")
})

it("uses a bearer header and omits cookies and redirects", async () => {
  let received: Request | undefined
  server.use(http.get(endpoint, ({ request }) => {
    received = request
    return HttpResponse.json({ items: [], next_cursor: null })
  }))
  tokenStore.set("operator-token")
  await apiFetch("/projects", { credentials: "include", redirect: "follow" })
  expect(received?.headers.get("Authorization")).toBe("Bearer operator-token")
  expect(received?.headers.has("Cookie")).toBe(false)
  expect(received?.credentials).toBe("omit")
  expect(received?.redirect).toBe("error")
})

it.each(["https://example.com", "//example.com", "/../healthz"])(
  "rejects paths outside the API prefix: %s",
  async (path) => {
    tokenStore.set("operator-token")
    await expect(apiFetch(path)).rejects.toMatchObject({ code: "invalid_api_path" })
  },
)
