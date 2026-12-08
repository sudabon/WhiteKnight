import { useRef, useState } from "react"
import type { FormEvent } from "react"
import { Navigate, useSearchParams } from "react-router"
import { ApiError, apiFetch } from "@/api/client"
import { useSession } from "@/auth/RequireAuth"
import { tokenStore } from "@/auth/tokenStore"
import { ErrorPanel } from "@/components/ErrorPanel"
import { Button } from "@/components/ui/button"

export function LoginPage() {
  const { authenticated } = useSession()
  const [params] = useSearchParams()
  const field = useRef<HTMLInputElement>(null)
  const inFlight = useRef(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<unknown>(null)

  if (authenticated) return <Navigate to="/projects" replace />

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const input = field.current
    const token = input?.value.trim()
    if (!token || !input || inFlight.current) return
    inFlight.current = true
    setPending(true)
    setError(null)
    input.value = ""
    try {
      await apiFetch("/projects?limit=1", { loginToken: token })
      tokenStore.set(token)
    } catch (reason) {
      setError(reason)
    } finally {
      inFlight.current = false
      setPending(false)
    }
  }

  const invalid = error instanceof ApiError && error.status === 401
  return (
    <main className="mx-auto flex min-h-dvh w-full max-w-md flex-col justify-center gap-5 px-5 py-12">
      <div className="border-l-4 border-primary pl-4">
        <h1 className="text-3xl font-semibold tracking-tight">WhiteKnight</h1>
      </div>
      <section className="rounded-xl border border-border bg-card p-7 shadow-sm" aria-labelledby="login-title">
        <h2 id="login-title" className="mb-5 text-lg font-semibold">オペレータログイン</h2>
        <div className="grid gap-4">
          {error ? <ErrorPanel error={error} message={invalid ? "オペレータトークンが無効です。" : undefined} />
            : params.get("reason") === "expired" && <ErrorPanel message="セッションが失効しました。再ログインしてください。" />}
          <form className="grid gap-3" onSubmit={submit}>
            <label className="text-sm font-medium" htmlFor="operator-token">オペレータトークン</label>
            <input
              autoComplete="new-password"
              className="min-h-11 min-w-0 rounded-md border border-border px-3 focus-visible:outline-2 focus-visible:outline-ring"
              disabled={pending}
              id="operator-token"
              ref={field}
              required
              type="password"
            />
            <Button className="mt-2" disabled={pending} type="submit">
              {pending ? "確認中…" : "ログイン"}
            </Button>
          </form>
        </div>
      </section>
    </main>
  )
}
