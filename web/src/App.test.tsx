import { screen } from "@testing-library/react"
import { expect, it } from "vitest"
import { renderApp } from "@/test/renderApp"

it("renders the console entry point", () => {
  renderApp()
  expect(screen.getByRole("heading", { name: "WhiteKnight" })).toBeVisible()
})
