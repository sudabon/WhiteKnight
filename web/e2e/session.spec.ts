import projectFixture from "../src/api/__fixtures__/project.json" with { type: "json" }
import type { Project } from "../src/api/types"
import { expect, test } from "./fixtures"
import { installMockServer } from "./mockServer"

test("login survives a reload and a 401 clears the tab session", async ({ page }) => {
  const token = "browser-test-operator-token"
  let expired = false
  await page.route("**/api/v1/projects?*", async (route) => {
    if (new URL(route.request().url()).searchParams.get("limit") !== "1") {
      await route.fallback()
      return
    }
    expect(route.request().headers().authorization).toBe(`Bearer ${token}`)
    await route.fulfill({ json: { items: [], next_cursor: null } })
  })
  await page.route("**/api/v1/projects", async (route) => {
    expect(route.request().headers().authorization).toBe(`Bearer ${token}`)
    await route.fulfill(expired ? { status: 401, json: { error: {
      code: "unauthorized", message: "authentication required",
    } } } : { json: { items: [], next_cursor: null } })
  })
  await page.goto("/")
  await page.getByLabel("オペレータトークン").fill(token)
  await page.getByRole("button", { name: "ログイン" }).click()
  await expect(page.getByRole("heading", { name: "プロジェクト一覧" })).toBeVisible()
  await page.reload()
  await expect(page.getByText("プロジェクトはありません。")).toBeVisible()

  const stored = await page.evaluate(() => ({
    cookie: document.cookie,
    local: JSON.stringify(localStorage),
    session: sessionStorage.getItem("wk.operator_token"),
    url: window.location.href,
  }))
  expect(stored.session).toBe(token)
  expect(stored.cookie + stored.local + stored.url).not.toContain(token)

  expired = true
  await page.reload()
  await expect(page).toHaveURL(/\/login\?reason=expired$/)
  await expect(page.getByRole("alert")).toContainText("再ログイン")
  expect(await page.evaluate(() => sessionStorage.getItem("wk.operator_token"))).toBeNull()
})

test("auth context secret is cleared after registration and never retained in storage, URL, or console", async ({ page }) => {
  const secret = "tok-userA-001"
  const consoleMessages: string[] = []
  page.on("console", (msg) => consoleMessages.push(msg.text()))

  const mock = await installMockServer(page, {
    initialProjects: [structuredClone(projectFixture) as Project],
  })

  await page.goto("/")
  await page.getByLabel("オペレータトークン").fill(mock.token)
  await page.getByRole("button", { name: "ログイン" }).click()
  await page.getByRole("link", { name: projectFixture.name }).click()
  await page.getByRole("link", { name: "認証コンテキスト" }).click()

  const secretInput = page.getByLabel(/資格情報 \(secret\)/)
  await page.getByLabel(/名前 \(name\)/).fill("userC")
  await secretInput.fill(secret)
  await page.getByRole("button", { name: "認証コンテキストを登録" }).click()

  await expect(page.getByText("Authorization: Bearer {{auth:userC}}")).toBeVisible()
  await expect(secretInput).toHaveValue("")

  const inspected = await page.evaluate(() => ({
    cookie: document.cookie,
    local: JSON.stringify(localStorage),
    session: JSON.stringify(sessionStorage),
    href: window.location.href,
  }))

  expect(inspected.cookie).not.toContain(secret)
  expect(inspected.local).not.toContain(secret)
  expect(inspected.session).not.toContain(secret)
  expect(inspected.href).not.toContain(secret)
  expect(consoleMessages.join("\n")).not.toContain(secret)
})
