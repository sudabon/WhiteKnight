import { checkSameOrigin, expect, test } from "./fixtures"

test("the built console loads on the same origin", async ({ page }) => {
  await page.goto("/")
  await expect(page.getByRole("heading", { name: "WhiteKnight" })).toBeVisible()
  await expect(page.getByLabel("オペレータトークン")).toBeVisible()
})

test("the origin check catches a request to another origin", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("The console base URL is required")
  const page = await browser.newPage()
  try {
    const check = checkSameOrigin(page, baseURL)
    await page.route("https://outside.invalid/**", (route) => route.abort())
    await page.goto(baseURL)
    await page.evaluate(async () => {
      await fetch("https://outside.invalid/probe").catch(() => undefined)
    })
    expect(check).toThrow(/outside\.invalid/)
  } finally {
    await page.close()
  }
})
