import { screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { http, HttpResponse } from "msw"
import { afterEach, beforeEach, expect, it, vi } from "vitest"
import authContextsFixture from "@/api/__fixtures__/auth-contexts.json"
import project from "@/api/__fixtures__/project.json"
import type { AuthContext } from "@/api/types"
import { tokenStore } from "@/auth/tokenStore"
import { renderApp } from "@/test/renderApp"
import { server } from "@/test/setup"

const endpoint = "*/api/v1/projects/p-1"

beforeEach(() => tokenStore.set("auth-ctx-test-token"))
afterEach(() => {
  vi.restoreAllMocks()
  tokenStore.clear()
})

it("registers a bearer auth context without header_name/cookie_name and never retains the secret", async () => {
  const secret = "tok-userA-001"
  const logSpy = vi.spyOn(console, "log").mockImplementation(() => {})
  const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {})
  const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {})
  const infoSpy = vi.spyOn(console, "info").mockImplementation(() => {})
  const debugSpy = vi.spyOn(console, "debug").mockImplementation(() => {})

  let postedBody: unknown = null
  let contexts: AuthContext[] = []

  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "created" })),
    http.get(`${endpoint}/auth-contexts`, () => HttpResponse.json({ auth_contexts: contexts })),
    http.post(`${endpoint}/auth-contexts`, async ({ request }) => {
      postedBody = await request.json()
      const created = {
        name: "userA",
        kind: "bearer" as const,
        secret: "****",
        credential_headers: ["Authorization"],
        credential_preview: [{ name: "Authorization", value: "Bearer {{auth:userA}}" }],
        known_object_ids: {},
        created_by: "operator",
        created_at: "2026-01-01T00:01:00.000Z",
      }
      contexts = [created]
      return HttpResponse.json(created, { status: 201 })
    }),
  )

  const { container, queryClient } = renderApp("/projects/p-1/auth-contexts")
  const user = userEvent.setup()

  expect(await screen.findByText(/anonymous/)).toBeVisible()
  const secretInput = screen.getByLabelText(/資格情報 \(secret\)/)
  expect(secretInput).toHaveAttribute("type", "password")
  expect(secretInput).toHaveAttribute("autocomplete", "new-password")

  await user.type(screen.getByLabelText(/名前 \(name\)/), "userA")
  await user.selectOptions(screen.getByLabelText(/種別 \(kind\)/), "bearer")
  await user.type(secretInput, secret)
  await user.click(screen.getByRole("button", { name: "認証コンテキストを登録" }))

  expect(await screen.findByText("Authorization: Bearer {{auth:userA}}")).toBeVisible()
  expect(screen.getByText("secret: ****")).toBeVisible()
  expect(secretInput).toHaveValue("")
  expect(postedBody).toEqual({
    name: "userA",
    kind: "bearer",
    secret,
  })

  // Secret must not be retained anywhere in DOM, query cache, storage, or console
  expect(container.textContent).not.toContain(secret)
  const formValues = [...container.querySelectorAll("input, textarea")]
    .map((el) => (el as HTMLInputElement | HTMLTextAreaElement).value)
    .join("")
  expect(formValues).not.toContain(secret)
  expect(JSON.stringify(queryClient.getQueryCache().getAll().map((q) => q.state.data))).not.toContain(secret)
  expect(JSON.stringify(sessionStorage)).not.toContain(secret)
  expect(JSON.stringify(localStorage)).not.toContain(secret)
  for (const spy of [logSpy, warnSpy, errorSpy, infoSpy, debugSpy]) {
    expect(JSON.stringify(spy.mock.calls)).not.toContain(secret)
  }
})

it("shows duplicate name error near name input and clears secret on 409 already_exists", async () => {
  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "created" })),
    http.get(`${endpoint}/auth-contexts`, () => HttpResponse.json(authContextsFixture)),
    http.post(`${endpoint}/auth-contexts`, () =>
      HttpResponse.json(
        { error: { code: "already_exists", message: "auth context already exists" } },
        { status: 409 },
      ),
    ),
  )

  renderApp("/projects/p-1/auth-contexts")
  const user = userEvent.setup()

  await screen.findByText("userA")
  const nameInput = screen.getByLabelText(/名前 \(name\)/)
  const secretInput = screen.getByLabelText(/資格情報 \(secret\)/)

  await user.type(nameInput, "userA")
  await user.type(secretInput, "tok-duplicate-secret")
  await user.click(screen.getByRole("button", { name: "認証コンテキストを登録" }))

  const nameLabel = nameInput.closest("label")!
  expect(await within(nameLabel).findByText(/already_exists/)).toBeVisible()
  expect(secretInput).toHaveValue("")
})

it("offers only bearer, cookie, and apikey as kind options (no login_flow)", async () => {
  server.use(
    http.get(endpoint, () => HttpResponse.json({ ...project, state: "created" })),
    http.get(`${endpoint}/auth-contexts`, () => HttpResponse.json({ auth_contexts: [] })),
  )

  renderApp("/projects/p-1/auth-contexts")
  const select = await screen.findByLabelText(/種別 \(kind\)/)
  const values = within(select)
    .getAllByRole("option")
    .map((option) => (option as HTMLOptionElement).value)

  expect(values).toEqual(["bearer", "cookie", "apikey"])
  expect(values).not.toContain("login_flow")
})
