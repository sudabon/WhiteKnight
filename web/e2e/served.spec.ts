import project from "../src/api/__fixtures__/project.json" with { type: "json" }
import { expect, test } from "./fixtures"

const engineUrl = process.env.WK_WEB_ENGINE_URL
const operatorToken = process.env.WK_WEB_ENGINE_TOKEN

test.use({ baseURL: engineUrl ?? "http://127.0.0.1:4173", trace: "off" })

test("the Go server's CSP allows login and the Radix confirmation dialog", async ({ page }) => {
  test.skip(!engineUrl || !operatorToken, "Requires a test engine serving web/dist")
  const violations: string[] = []
  page.on("console", (message) => {
    const text = message.text()
    if (/Content Security Policy|violates.*directive/i.test(text)) violations.push(text)
  })
  await page.route("**/api/v1/projects", (route) =>
    route.fulfill({ json: { items: [project], next_cursor: null } }))
  await page.route("**/api/v1/projects/p-1", (route) => route.fulfill({ json: project }))

  const response = await page.goto("/")
  expect(response?.headers()["content-security-policy"]).toContain("script-src 'self';")
  await expect(page.getByRole("heading", { name: "WhiteKnight" })).toBeVisible()
  await page.getByLabel("オペレータトークン").fill(operatorToken ?? "")
  await page.getByRole("button", { name: "ログイン" }).click()
  await page.getByRole("link", { name: project.name }).click()
  await page.getByRole("button", { name: "プロジェクトを取り消す" }).click()
  const dialog = page.getByRole("alertdialog")
  await expect(dialog).toBeVisible()
  await dialog.getByRole("button", { name: "閉じる" }).click()
  await expect(dialog).toHaveCount(0)
  expect(violations).toEqual([])
})
