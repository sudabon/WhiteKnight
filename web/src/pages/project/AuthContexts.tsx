import * as AlertDialog from "@radix-ui/react-alert-dialog"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useRef, useState } from "react"
import type { FormEvent } from "react"
import { Link, useOutletContext } from "react-router"
import { ApiError } from "@/api/client"
import { deleteAuthContext, listAuthContexts, registerAuthContext } from "@/api/endpoints/authContexts"
import type { RegisterAuthContextPayload } from "@/api/endpoints/authContexts"
import { getCandidates } from "@/api/endpoints/candidates"
import { projectPath } from "@/api/endpoints/projects"
import { authContextKinds } from "@/api/types"
import type { AuthContextKind, CandidatesResponse, ObjectTypeEntry, Project } from "@/api/types"
import { tokenStore } from "@/auth/tokenStore"
import { ErrorPanel } from "@/components/ErrorPanel"
import { Button } from "@/components/ui/button"
import { getStateActions } from "@/domain/stateActions"
import { mapFieldErrors, refreshOnInvalidState } from "@/lib/formErrors"
import { formatTime } from "@/lib/time"

const kindLabels: Record<AuthContextKind, string> = {
  bearer: "Bearer トークン (bearer)",
  cookie: "Cookie (cookie)",
  apikey: "API キー (apikey)",
}

const objectKindPattern = /^[a-z][a-z0-9_]{0,63}$/

type HintRow = {
  id: number
  kind: string
  idsText: string
}

type PendingAction =
  | { type: "register"; payloadWithoutSecret: Omit<RegisterAuthContextPayload, "secret"> }
  | { type: "delete"; name: string }

function parseIds(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
}

function resolveAuthField(field: string): string | null {
  if (field === "name") return "name"
  if (field === "kind") return "kind"
  if (field === "secret") return "secret"
  if (field === "header_name") return "header_name"
  if (field === "cookie_name") return "cookie_name"
  if (field === "known_object_ids" || field.startsWith("known_object_ids.")) return "known_object_ids"
  return null
}

function formatObjectTypeSummary(entry: ObjectTypeEntry): string {
  const params = entry.id_params.map((ref) => `${ref.endpoint_id} (${ref.param})`).join(", ")
  const hinted = entry.hinted_by.length > 0 ? entry.hinted_by.join(", ") : "なし"
  return `${entry.kind} — ID パラメータ: ${params || "なし"} / ヒント登録済み: ${hinted}`
}

export function AuthContexts() {
  const project = useOutletContext<Project>()
  const { id, state } = project
  const actions = getStateActions(state)
  const queryClient = useQueryClient()

  const listQuery = useQuery({
    queryKey: ["project-resources", id, "auth-contexts"],
    queryFn: ({ signal }) => listAuthContexts(id, signal),
  })

  const candidatesQuery = useQuery({
    queryKey: ["project-resources", id, "candidates"],
    queryFn: ({ signal }) => getCandidates(id, signal),
    enabled: actions.viewCandidates,
  })

  const objectTypes = candidatesQuery.data?.object_types ?? []
  const approvedCount =
    candidatesQuery.data?.candidates.filter((c) => c.approval.status === "approved").length ?? 0

  // Form state (secret is strictly uncontrolled via ref — design D9)
  const secretRef = useRef<HTMLInputElement>(null)
  const submitting = useRef(false)
  const nextRowId = useRef(1)

  const [name, setName] = useState("")
  const [kind, setKind] = useState<AuthContextKind>("bearer")
  const [headerName, setHeaderName] = useState("")
  const [cookieName, setCookieName] = useState("")
  const [hintRows, setHintRows] = useState<HintRow[]>([])
  const [clientErrors, setClientErrors] = useState<Record<string, string[]>>({})

  // Pending dialog state
  const [pendingReplan, setPendingReplan] = useState<PendingAction | null>(null)
  const [pendingSimpleDelete, setPendingSimpleDelete] = useState<string | null>(null)
  const [invalidatedSummary, setInvalidatedSummary] = useState<{ count: number; ids: string[] } | null>(null)

  function clearSecretInput() {
    if (secretRef.current) secretRef.current.value = ""
  }

  async function refreshCandidatesAfterMutation(previousApprovedIds: Set<string>) {
    if (state !== "awaiting_approval") return
    const updated = await queryClient.fetchQuery({
      queryKey: ["project-resources", id, "candidates"],
      queryFn: ({ signal }) => getCandidates(id, signal),
      staleTime: 0,
    })
    const invalidated = updated.candidates.filter((c) => c.approval.status === "invalidated")
    const newlyInvalidated = invalidated.filter((c) => previousApprovedIds.has(c.id))
    const ids = (newlyInvalidated.length > 0 ? newlyInvalidated : invalidated).map((c) => c.id)
    setInvalidatedSummary({ count: invalidated.length, ids })
  }

  const registerMutation = useMutation({
    mutationFn: (payload: RegisterAuthContextPayload) => registerAuthContext(id, payload),
    onMutate: () => {
      const cached = queryClient.getQueryData<CandidatesResponse>(["project-resources", id, "candidates"])
      const prevApproved = new Set(
        cached?.candidates.filter((c) => c.approval.status === "approved").map((c) => c.id) ?? [],
      )
      return { revision: tokenStore.getRevision(), prevApproved }
    },
    onSuccess: async (_, __, ctx) => {
      if (ctx?.revision !== tokenStore.getRevision()) return
      setName("")
      setHeaderName("")
      setCookieName("")
      setHintRows([])
      setClientErrors({})
      await queryClient.invalidateQueries({ queryKey: ["project-resources", id, "auth-contexts"] })
      await refreshCandidatesAfterMutation(ctx?.prevApproved ?? new Set())
    },
    onError: (error, _, ctx) => {
      if (ctx?.revision !== tokenStore.getRevision()) return
      refreshOnInvalidState(queryClient, id, error)
    },
    onSettled: () => {
      clearSecretInput()
      submitting.current = false
      setPendingReplan(null)
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (targetName: string) => deleteAuthContext(id, targetName),
    onMutate: () => {
      const cached = queryClient.getQueryData<CandidatesResponse>(["project-resources", id, "candidates"])
      const prevApproved = new Set(
        cached?.candidates.filter((c) => c.approval.status === "approved").map((c) => c.id) ?? [],
      )
      return { revision: tokenStore.getRevision(), prevApproved }
    },
    onSuccess: async (_, __, ctx) => {
      if (ctx?.revision !== tokenStore.getRevision()) return
      await queryClient.invalidateQueries({ queryKey: ["project-resources", id, "auth-contexts"] })
      await refreshCandidatesAfterMutation(ctx?.prevApproved ?? new Set())
    },
    onError: (error, _, ctx) => {
      if (ctx?.revision !== tokenStore.getRevision()) return
      refreshOnInvalidState(queryClient, id, error)
    },
    onSettled: () => {
      submitting.current = false
      setPendingReplan(null)
      setPendingSimpleDelete(null)
    },
  })

  function addHintRow() {
    const defaultKind = objectTypes.length > 0 ? objectTypes[0].kind : ""
    setHintRows((rows) => [...rows, { id: nextRowId.current++, kind: defaultKind, idsText: "" }])
  }

  function updateHintRow(rowId: number, patch: Partial<Omit<HintRow, "id">>) {
    setHintRows((rows) => rows.map((row) => (row.id === rowId ? { ...row, ...patch } : row)))
  }

  function removeHintRow(rowId: number) {
    setHintRows((rows) => rows.filter((row) => row.id !== rowId))
  }

  function buildPayloadWithoutSecret(): Omit<RegisterAuthContextPayload, "secret"> | null {
    const errors: Record<string, string[]> = {}
    const trimmedName = name.trim()
    const secretVal = secretRef.current?.value ?? ""

    if (!trimmedName) errors.name = ["名前を入力してください。"]
    if (!secretVal) errors.secret = ["資格情報 (secret) を入力してください。"]
    if (kind === "apikey" && !headerName.trim()) {
      errors.header_name = ["ヘッダ名 (header_name) を入力してください。"]
    }
    if (kind === "cookie" && !cookieName.trim()) {
      errors.cookie_name = ["Cookie 名 (cookie_name) を入力してください。"]
    }

    const knownObjectIds: Record<string, string[]> = {}
    for (const row of hintRows) {
      const ids = parseIds(row.idsText)
      const rowKind = row.kind.trim()
      if (!rowKind && ids.length === 0) continue
      if (!rowKind) {
        errors.known_object_ids = [
          ...(errors.known_object_ids ?? []),
          "オブジェクト種別名を指定してください。",
        ]
        continue
      }
      if (objectTypes.length === 0 && !objectKindPattern.test(rowKind)) {
        errors.known_object_ids = [
          ...(errors.known_object_ids ?? []),
          `オブジェクト種別名 "${rowKind}" は小文字英字で始まる小文字英数字と _ で入力してください。`,
        ]
        continue
      }
      if (ids.length === 0) {
        errors.known_object_ids = [
          ...(errors.known_object_ids ?? []),
          `種別 "${rowKind}" の ID を 1 件以上入力してください。`,
        ]
        continue
      }
      knownObjectIds[rowKind] = [...(knownObjectIds[rowKind] ?? []), ...ids]
    }

    setClientErrors(errors)
    if (Object.keys(errors).length > 0) return null

    const payload: Omit<RegisterAuthContextPayload, "secret"> = {
      name: trimmedName,
      kind,
    }
    if (kind === "apikey") payload.header_name = headerName.trim()
    if (kind === "cookie") payload.cookie_name = cookieName.trim()
    if (Object.keys(knownObjectIds).length > 0) payload.known_object_ids = knownObjectIds
    return payload
  }

  function handleRegisterSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!actions.mutateAuthContexts || submitting.current || registerMutation.isPending) return
    registerMutation.reset()
    setInvalidatedSummary(null)
    const payloadWithoutSecret = buildPayloadWithoutSecret()
    if (!payloadWithoutSecret) return

    if (state === "awaiting_approval") {
      setPendingReplan({ type: "register", payloadWithoutSecret })
      return
    }
    const secretVal = secretRef.current?.value ?? ""
    submitting.current = true
    registerMutation.mutate({ ...payloadWithoutSecret, secret: secretVal })
  }

  function requestDelete(targetName: string) {
    if (!actions.mutateAuthContexts || submitting.current || deleteMutation.isPending) return
    deleteMutation.reset()
    setInvalidatedSummary(null)
    if (state === "awaiting_approval") {
      setPendingReplan({ type: "delete", name: targetName })
    } else {
      setPendingSimpleDelete(targetName)
    }
  }

  function confirmReplanAction() {
    if (!pendingReplan || submitting.current) return
    if (pendingReplan.type === "register") {
      const secretVal = secretRef.current?.value ?? ""
      submitting.current = true
      registerMutation.mutate({ ...pendingReplan.payloadWithoutSecret, secret: secretVal })
    } else {
      submitting.current = true
      deleteMutation.mutate(pendingReplan.name)
    }
  }

  function confirmSimpleDelete() {
    if (!pendingSimpleDelete || submitting.current) return
    submitting.current = true
    deleteMutation.mutate(pendingSimpleDelete)
  }

  const mappedRegisterErrors = mapFieldErrors(registerMutation.error, resolveAuthField)
  const registerApiErr = registerMutation.error instanceof ApiError ? registerMutation.error : null
  const isAlreadyExists = registerApiErr?.status === 409 && registerApiErr.code === "already_exists"
  const isUnsupportedKind = registerApiErr?.status === 422 && registerApiErr.code === "unsupported_auth_kind"

  const fieldErrorsFor = (key: string) => [
    ...(clientErrors[key] ?? []),
    ...(mappedRegisterErrors.byField[key] ?? []),
  ]

  const contexts = listQuery.data?.auth_contexts ?? []
  const mutating = registerMutation.isPending || deleteMutation.isPending

  return (
    <section className="grid min-w-0 gap-5" aria-labelledby="auth-contexts-heading">
      <h2 id="auth-contexts-heading" className="text-lg font-semibold">認証コンテキスト</h2>

      <div className="rounded-md border border-border bg-card p-4 text-sm text-muted">
        未認証の <code className="font-semibold text-foreground">anonymous</code> コンテキストは登録不要で常に利用できます。
      </div>

      {invalidatedSummary !== null && (
        <div role="status" className="grid gap-1 rounded-md border border-amber-300 bg-amber-50 p-4 text-sm text-amber-950">
          <p className="font-medium">
            認証コンテキストの変更に伴い計画を再生成しました。承認が無効化された候補 (invalidated): {invalidatedSummary.count} 件
          </p>
          {invalidatedSummary.ids.length > 0 && (
            <p className="font-mono text-xs">対象候補: {invalidatedSummary.ids.join(", ")}</p>
          )}
          <Link
            to={`${projectPath(id)}/candidates`}
            className="text-xs font-medium text-primary underline-offset-4 hover:underline"
          >
            候補一覧で再承認が必要な候補を確認する
          </Link>
        </div>
      )}

      {listQuery.isPending && <p role="status" className="text-muted">認証コンテキストを読み込んでいます…</p>}
      {listQuery.error && <ErrorPanel error={listQuery.error} />}
      {deleteMutation.error && <ErrorPanel error={deleteMutation.error} />}

      {listQuery.isSuccess && (
        <div className="grid gap-3">
          {contexts.length === 0 ? (
            <p className="rounded-lg border border-border bg-card p-5 text-sm text-muted">
              登録済みの認証コンテキストはありません。
            </p>
          ) : (
            <ul className="grid gap-3">
              {contexts.map((ctx) => (
                <li key={ctx.name} className="grid gap-3 rounded-lg border border-border bg-card p-5 text-sm">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-3">
                      <span className="text-base font-semibold break-words">{ctx.name}</span>
                      <span className="rounded bg-background px-2 py-0.5 text-xs font-medium">{ctx.kind}</span>
                      <span className="font-mono text-xs text-muted">secret: {ctx.secret}</span>
                    </div>
                    <Button
                      type="button"
                      variant="outline"
                      disabled={!actions.mutateAuthContexts || mutating}
                      onClick={() => requestDelete(ctx.name)}
                    >
                      {ctx.name} を削除
                    </Button>
                  </div>
                  <dl className="grid gap-3 sm:grid-cols-2">
                    {ctx.header_name && (
                      <div>
                        <dt className="text-xs text-muted">ヘッダ名 (header_name)</dt>
                        <dd className="font-mono text-xs break-words">{ctx.header_name}</dd>
                      </div>
                    )}
                    {ctx.cookie_name && (
                      <div>
                        <dt className="text-xs text-muted">Cookie 名 (cookie_name)</dt>
                        <dd className="font-mono text-xs break-words">{ctx.cookie_name}</dd>
                      </div>
                    )}
                    <div>
                      <dt className="text-xs text-muted">資格情報プレビュー (credential_preview)</dt>
                      <dd className="mt-1 grid gap-1 font-mono text-xs">
                        {ctx.credential_preview.map((preview, idx) => (
                          <code key={idx} className="break-words">{preview.name}: {preview.value}</code>
                        ))}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-xs text-muted">既知オブジェクト ID (known_object_ids)</dt>
                      <dd className="mt-1 font-mono text-xs break-words">
                        {Object.keys(ctx.known_object_ids).length === 0 ? (
                          <span className="text-muted">なし</span>
                        ) : (
                          Object.entries(ctx.known_object_ids).map(([objKind, ids]) => (
                            <div key={objKind}>{objKind}: {ids.join(", ")}</div>
                          ))
                        )}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-xs text-muted">作成者</dt>
                      <dd className="break-words">{ctx.created_by}</dd>
                    </div>
                    <div>
                      <dt className="text-xs text-muted">作成日時</dt>
                      <dd className="tabular-nums">{formatTime(ctx.created_at)}</dd>
                    </div>
                  </dl>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      <form
        noValidate
        className="grid gap-4 rounded-lg border border-border bg-card p-5"
        onSubmit={handleRegisterSubmit}
        aria-labelledby="register-auth-heading"
      >
        <h3 id="register-auth-heading" className="text-base font-semibold">認証コンテキストを登録</h3>
        {!actions.mutateAuthContexts && (
          <p className="text-sm text-muted">現在の状態 ({state}) では認証コンテキストの登録・削除はできません。</p>
        )}

        <div className="grid gap-4 sm:grid-cols-2">
          <label className="grid gap-1 text-sm font-medium">
            名前 (name)
            <input
              type="text"
              className="min-h-10 rounded-md border border-border px-3 font-normal"
              disabled={!actions.mutateAuthContexts || mutating}
              value={name}
              onChange={(event) => setName(event.currentTarget.value)}
            />
            {fieldErrorsFor("name").map((msg, i) => (
              <span key={i} className="text-xs font-normal text-red-800">{msg}</span>
            ))}
            {isAlreadyExists && (
              <span className="text-xs font-normal text-red-800">
                同じ名前の認証コンテキストが既に登録されています ({registerApiErr.code})。
              </span>
            )}
          </label>

          <label className="grid gap-1 text-sm font-medium">
            種別 (kind)
            <select
              className="min-h-10 rounded-md border border-border bg-card px-3 font-normal"
              disabled={!actions.mutateAuthContexts || mutating}
              value={kind}
              onChange={(event) => {
                const value = event.currentTarget.value
                if (authContextKinds.some((k) => k === value)) {
                  setKind(value as AuthContextKind)
                }
              }}
            >
              {authContextKinds.map((k) => (
                <option key={k} value={k}>{kindLabels[k]}</option>
              ))}
            </select>
            {fieldErrorsFor("kind").map((msg, i) => (
              <span key={i} className="text-xs font-normal text-red-800">{msg}</span>
            ))}
            {isUnsupportedKind && (
              <span className="text-xs font-normal text-red-800">
                未対応の種別です ({registerApiErr.code}): {registerApiErr.message}
              </span>
            )}
          </label>
        </div>

        <label className="grid gap-1 text-sm font-medium">
          資格情報 (secret)
          <input
            ref={secretRef}
            type="password"
            autoComplete="new-password"
            disabled={!actions.mutateAuthContexts || mutating}
            className="min-h-10 rounded-md border border-border px-3 font-normal"
          />
          {fieldErrorsFor("secret").map((msg, i) => (
            <span key={i} className="text-xs font-normal text-red-800">{msg}</span>
          ))}
        </label>

        {kind === "apikey" && (
          <label className="grid gap-1 text-sm font-medium">
            ヘッダ名 (header_name)
            <input
              type="text"
              className="min-h-10 rounded-md border border-border px-3 font-normal"
              disabled={!actions.mutateAuthContexts || mutating}
              value={headerName}
              onChange={(event) => setHeaderName(event.currentTarget.value)}
              placeholder="X-API-Key"
            />
            {fieldErrorsFor("header_name").map((msg, i) => (
              <span key={i} className="text-xs font-normal text-red-800">{msg}</span>
            ))}
          </label>
        )}

        {kind === "cookie" && (
          <label className="grid gap-1 text-sm font-medium">
            Cookie 名 (cookie_name)
            <input
              type="text"
              className="min-h-10 rounded-md border border-border px-3 font-normal"
              disabled={!actions.mutateAuthContexts || mutating}
              value={cookieName}
              onChange={(event) => setCookieName(event.currentTarget.value)}
              placeholder="session_id"
            />
            {fieldErrorsFor("cookie_name").map((msg, i) => (
              <span key={i} className="text-xs font-normal text-red-800">{msg}</span>
            ))}
          </label>
        )}

        <fieldset className="grid gap-3 rounded-md border border-border p-4">
          <legend className="px-1 text-sm font-medium">既知オブジェクト ID ヒント (known_object_ids・任意)</legend>

          {state === "created" ? (
            <div className="grid gap-1 text-xs text-muted">
              <p>オブジェクト種別の一覧は調査の完了後に分かります。調査前は種別名を自由入力してください。</p>
              <p>形式: 小文字英字で始まる小文字英数字と _（単数形の snake_case、例: order, order_item）</p>
            </div>
          ) : objectTypes.length > 0 ? (
            <div className="grid gap-1 rounded bg-background p-3 text-xs">
              <p className="font-medium text-foreground">検出されたオブジェクト種別 (object_types)</p>
              <ul className="list-disc space-y-1 pl-5">
                {objectTypes.map((entry) => (
                  <li key={entry.kind}>{formatObjectTypeSummary(entry)}</li>
                ))}
              </ul>
            </div>
          ) : (
            <p className="text-xs text-muted">検出されたオブジェクト種別はありません。種別名を自由入力できます。</p>
          )}

          {hintRows.map((row, index) => (
            <div key={row.id} className="grid gap-3 rounded border border-border p-3 sm:grid-cols-[1fr_2fr_auto]">
              <label className="grid gap-1 text-xs font-medium">
                オブジェクト種別 ({index + 1})
                {objectTypes.length > 0 ? (
                  <select
                    aria-label={`オブジェクト種別 ${index + 1}`}
                    className="min-h-9 rounded-md border border-border bg-card px-2 font-normal"
                    disabled={!actions.mutateAuthContexts || mutating}
                    value={row.kind}
                    onChange={(event) => updateHintRow(row.id, { kind: event.currentTarget.value })}
                  >
                    <option value="">種別を選択</option>
                    {objectTypes.map((entry) => (
                      <option key={entry.kind} value={entry.kind}>{entry.kind}</option>
                    ))}
                  </select>
                ) : (
                  <input
                    aria-label={`オブジェクト種別 ${index + 1}`}
                    type="text"
                    className="min-h-9 rounded-md border border-border px-2 font-mono font-normal"
                    disabled={!actions.mutateAuthContexts || mutating}
                    value={row.kind}
                    onChange={(event) => updateHintRow(row.id, { kind: event.currentTarget.value })}
                    placeholder="order"
                  />
                )}
              </label>
              <label className="grid gap-1 text-xs font-medium">
                ID 一覧 (1 行 1 件)
                <textarea
                  aria-label={`ID 一覧 ${index + 1}`}
                  rows={2}
                  className="rounded-md border border-border p-2 font-mono text-xs font-normal"
                  disabled={!actions.mutateAuthContexts || mutating}
                  value={row.idsText}
                  onChange={(event) => updateHintRow(row.id, { idsText: event.currentTarget.value })}
                  placeholder={"2001\n2002"}
                />
              </label>
              <div className="flex items-end">
                <Button
                  type="button"
                  variant="outline"
                  disabled={!actions.mutateAuthContexts || mutating}
                  onClick={() => removeHintRow(row.id)}
                >
                  削除
                </Button>
              </div>
            </div>
          ))}

          <div>
            <Button
              type="button"
              variant="outline"
              disabled={!actions.mutateAuthContexts || mutating}
              onClick={addHintRow}
            >
              ID ヒントを追加
            </Button>
          </div>

          {fieldErrorsFor("known_object_ids").map((msg, i) => (
            <span key={i} className="text-xs font-normal text-red-800">{msg}</span>
          ))}
        </fieldset>

        {registerMutation.error && !pendingReplan && (
          <ErrorPanel error={registerMutation.error} details={mappedRegisterErrors.unmatched} />
        )}

        <div>
          <Button type="submit" disabled={!actions.mutateAuthContexts || mutating}>
            {registerMutation.isPending ? "登録中…" : "認証コンテキストを登録"}
          </Button>
        </div>
      </form>

      {/* Simple delete confirmation dialog (state === created) */}
      <AlertDialog.Root
        open={pendingSimpleDelete !== null}
        onOpenChange={(open) => {
          if (!open && !submitting.current) setPendingSimpleDelete(null)
        }}
      >
        <AlertDialog.Portal>
          <AlertDialog.Overlay className="fixed inset-0 z-40 bg-slate-950/45" />
          <AlertDialog.Content className="fixed top-1/2 left-1/2 z-50 max-h-[90dvh] w-[calc(100%_-_2rem)] max-w-md -translate-x-1/2 -translate-y-1/2 overflow-auto rounded-xl border border-border bg-card p-6 shadow-lg">
            <AlertDialog.Title className="text-lg font-semibold">認証コンテキストの削除</AlertDialog.Title>
            <AlertDialog.Description className="mt-2 text-sm leading-relaxed text-muted">
              認証コンテキスト「{pendingSimpleDelete}」を削除しますか？
            </AlertDialog.Description>
            <div className="mt-5 flex flex-wrap justify-end gap-2">
              <AlertDialog.Cancel asChild>
                <Button type="button" variant="outline" disabled={deleteMutation.isPending}>中止</Button>
              </AlertDialog.Cancel>
              <Button
                type="button"
                className="bg-red-800 hover:bg-red-900"
                disabled={deleteMutation.isPending}
                onClick={confirmSimpleDelete}
              >
                {deleteMutation.isPending ? "削除中…" : "削除を確定"}
              </Button>
            </div>
          </AlertDialog.Content>
        </AlertDialog.Portal>
      </AlertDialog.Root>

      {/* Replan / invalidation notice dialog (state === awaiting_approval) */}
      <AlertDialog.Root
        open={pendingReplan !== null}
        onOpenChange={(open) => {
          if (!open && !submitting.current) setPendingReplan(null)
        }}
      >
        <AlertDialog.Portal>
          <AlertDialog.Overlay className="fixed inset-0 z-40 bg-slate-950/45" />
          <AlertDialog.Content className="fixed top-1/2 left-1/2 z-50 max-h-[90dvh] w-[calc(100%_-_2rem)] max-w-lg -translate-x-1/2 -translate-y-1/2 overflow-auto rounded-xl border border-border bg-card p-6 shadow-lg">
            <AlertDialog.Title className="text-lg font-semibold">承認の無効化に関する確認</AlertDialog.Title>
            <AlertDialog.Description className="mt-2 grid gap-2 text-sm leading-relaxed text-muted">
              <span>認証コンテキストを変更すると、全候補の検証計画が再生成されます。</span>
              <span>
                計画ハッシュが変わった候補および承認不可になった候補の承認は無効化され、再承認が必要になります。
              </span>
              <span className="font-medium text-foreground">
                現在の承認済み候補: {approvedCount} 件
              </span>
            </AlertDialog.Description>
            <div className="mt-5 flex flex-wrap justify-end gap-2">
              <AlertDialog.Cancel asChild>
                <Button type="button" variant="outline" disabled={mutating}>中止</Button>
              </AlertDialog.Cancel>
              <Button type="button" disabled={mutating} onClick={confirmReplanAction}>
                {mutating ? "処理中…" : "変更を確定"}
              </Button>
            </div>
          </AlertDialog.Content>
        </AlertDialog.Portal>
      </AlertDialog.Root>
    </section>
  )
}
