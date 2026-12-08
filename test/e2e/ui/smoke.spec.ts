import { expect, test } from "@playwright/test"

test("displays the completed V-go-echo project and its two vulnerable findings", async ({ page }) => {
  const token = process.env.E2E_OPERATOR_TOKEN
  const projectName = process.env.E2E_PROJECT_NAME || "V-go-echo"
  expect(token, "E2E_OPERATOR_TOKEN must be set").toBeTruthy()

  const cspViolations: string[] = []
  page.on("console", (message) => {
    const text = message.text()
    if (/Content Security Policy|violates.*directive/i.test(text)) {
      cspViolations.push(text)
    }
  })

  await page.goto("/")
  await expect(page.getByRole("heading", { name: "WhiteKnight" })).toBeVisible()
  await page.getByLabel("オペレータトークン").fill(token!)
  await page.getByRole("button", { name: "ログイン" }).click()

  await expect(page.getByRole("heading", { name: "プロジェクト一覧" })).toBeVisible()

  const projectLink = page.getByRole("link", { name: projectName, exact: true })
  const loadMoreButton = page.getByRole("button", { name: "続きを読み込む" })
  for (let i = 0; i < 5; i++) {
    if (await projectLink.isVisible()) break
    if (!(await loadMoreButton.isVisible())) break
    await loadMoreButton.click()
  }
  await expect(projectLink).toBeVisible()
  await projectLink.click()

  await expect(page.getByRole("heading", { name: projectName, exact: true })).toBeVisible()
  await expect(page.getByText("done", { exact: true })).toBeVisible()

  await page.getByRole("link", { name: "所見", exact: true }).click()
  await expect(page.getByRole("heading", { name: "所見", exact: true })).toBeVisible()

  const summary = page.getByLabel("判定サマリー")
  await expect(summary).toBeVisible()
  await expect(
    summary.locator("div", { hasText: "脆弱性あり (vulnerable)" }).locator("dd"),
  ).toHaveText("2")

  const vulnerableCards = page
    .locator("ol > li")
    .filter({ hasText: "脆弱性あり (vulnerable)" })
  await expect(vulnerableCards).toHaveCount(2)
  expect(cspViolations).toEqual([])
})
