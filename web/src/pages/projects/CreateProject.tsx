import * as AlertDialog from "@radix-ui/react-alert-dialog"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useRef, useState } from "react"
import type { FormEvent } from "react"
import { Link, useNavigate } from "react-router"
import { ApiError } from "@/api/client"
import { createProject, projectPath } from "@/api/endpoints/projects"
import { tokenStore } from "@/auth/tokenStore"
import { ErrorPanel } from "@/components/ErrorPanel"
import { Button } from "@/components/ui/button"
import { mapFieldErrors } from "@/lib/formErrors"

type CreateMetadata = {
  name: string
  start_url: string
  allowed_api_domains: string[]
  allowed_internal_cidrs?: string[]
  rate_limit_rps?: number
  max_concurrency?: number
  request_timeout_seconds?: number
}

type PreparedSubmission = {
  metadata: CreateMetadata
  sourceZip: File
  openapiYaml: File
}

function parseLines(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`
}

function resolveProjectField(field: string): string | null {
  if (field === "name") return "name"
  if (field === "start_url") return "start_url"
  if (field === "allowed_api_domains" || /^allowed_api_domains\[\d+\]$/.test(field)) {
    return "allowed_api_domains"
  }
  if (field === "allowed_internal_cidrs" || /^allowed_internal_cidrs\[\d+\]$/.test(field)) {
    return "allowed_internal_cidrs"
  }
  if (field === "rate_limit_rps") return "rate_limit_rps"
  if (field === "max_concurrency") return "max_concurrency"
  if (field === "request_timeout_seconds") return "request_timeout_seconds"
  if (field === "source_zip") return "source_zip"
  if (field === "openapi_yaml") return "openapi_yaml"
  return null
}

function formatIndexedReason(field: string, reason: string): string {
  const match = /\[(\d+)\]$/.exec(field)
  if (!match) return reason
  const lineNumber = Number(match[1]) + 1
  return `${lineNumber} 行目: ${reason}`
}

export function CreateProject() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const submitting = useRef(false)

  const [name, setName] = useState("")
  const [startUrl, setStartUrl] = useState("")
  const [allowedDomainsText, setAllowedDomainsText] = useState("")
  const [allowedCidrsText, setAllowedCidrsText] = useState("")
  const [rateLimitRps, setRateLimitRps] = useState("")
  const [maxConcurrency, setMaxConcurrency] = useState("")
  const [requestTimeout, setRequestTimeout] = useState("")
  const [sourceZip, setSourceZip] = useState<File | null>(null)
  const [openapiYaml, setOpenapiYaml] = useState<File | null>(null)

  const [clientErrors, setClientErrors] = useState<Record<string, string[]>>({})
  const [pendingSubmit, setPendingSubmit] = useState<PreparedSubmission | null>(null)

  const mutation = useMutation({
    mutationFn: (submission: PreparedSubmission) => {
      const formData = new FormData()
      formData.append("metadata", JSON.stringify(submission.metadata))
      formData.append("source_zip", submission.sourceZip, submission.sourceZip.name)
      formData.append("openapi_yaml", submission.openapiYaml, submission.openapiYaml.name)
      return createProject(formData)
    },
    onMutate: () => tokenStore.getRevision(),
    onSuccess: (created, _, revision) => {
      if (revision !== tokenStore.getRevision()) return
      queryClient.setQueryData(["project", created.id], created)
      void queryClient.invalidateQueries({ queryKey: ["projects"] })
      void navigate(projectPath(created.id), { replace: true })
    },
    onSettled: () => {
      submitting.current = false
      setPendingSubmit(null)
    },
  })

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    mutation.reset()
    const errors: Record<string, string[]> = {}
    const trimmedName = name.trim()
    const trimmedStartUrl = startUrl.trim()
    const domains = parseLines(allowedDomainsText)
    const cidrs = parseLines(allowedCidrsText)

    if (!trimmedName) errors.name = ["プロジェクト名を入力してください。"]
    if (!trimmedStartUrl) errors.start_url = ["開始 URL を入力してください。"]
    if (domains.length === 0) errors.allowed_api_domains = ["許可ドメインを 1 件以上入力してください。"]
    if (!sourceZip) errors.source_zip = ["ソース zip ファイルを選択してください。"]
    if (!openapiYaml) errors.openapi_yaml = ["OpenAPI ファイルを選択してください。"]

    const metadata: CreateMetadata = {
      name: trimmedName,
      start_url: trimmedStartUrl,
      allowed_api_domains: domains,
    }
    if (cidrs.length > 0) metadata.allowed_internal_cidrs = cidrs

    const optionalNumbers: [string, string, keyof Pick<CreateMetadata, "rate_limit_rps" | "max_concurrency" | "request_timeout_seconds">][] = [
      ["rate_limit_rps", rateLimitRps, "rate_limit_rps"],
      ["max_concurrency", maxConcurrency, "max_concurrency"],
      ["request_timeout_seconds", requestTimeout, "request_timeout_seconds"],
    ]
    for (const [key, raw, prop] of optionalNumbers) {
      const trimmed = raw.trim()
      if (trimmed !== "") {
        const parsed = Number(trimmed)
        if (!Number.isFinite(parsed)) {
          errors[key] = ["数値で入力してください。"]
        } else {
          metadata[prop] = parsed
        }
      }
    }

    setClientErrors(errors)
    if (Object.keys(errors).length > 0 || !sourceZip || !openapiYaml) return
    setPendingSubmit({ metadata, sourceZip, openapiYaml })
  }

  function confirmSubmit() {
    if (!pendingSubmit || submitting.current || mutation.isPending) return
    submitting.current = true
    mutation.mutate(pendingSubmit)
  }

  const serverMapped = mapFieldErrors(mutation.error, resolveProjectField)
  const serverIndexed: Record<string, string[]> = {}
  if (mutation.error instanceof ApiError) {
    for (const detail of mutation.error.details) {
      const key = resolveProjectField(detail.field)
      if (key) {
        serverIndexed[key] = [...(serverIndexed[key] ?? []), formatIndexedReason(detail.field, detail.reason)]
      }
    }
  }

  const fileCode = mutation.error instanceof ApiError ? mutation.error.code : ""
  const fileMessage = mutation.error instanceof ApiError ? mutation.error.message : ""
  const isSourceZipCode = fileCode.startsWith("source_zip_")
  const isOpenapiCode = fileCode.startsWith("openapi_")
  const isGeneralFileCode =
    fileCode === "duplicate_part" || fileCode === "unexpected_file_part" || fileCode === "request_too_large"

  const fieldErrorsFor = (key: string) => [...(clientErrors[key] ?? []), ...(serverIndexed[key] ?? [])]

  return (
    <section className="grid max-w-3xl gap-5" aria-labelledby="create-project-heading">
      <div>
        <Link className="text-sm font-medium text-primary underline-offset-4 hover:underline" to="/projects">
          プロジェクト一覧に戻る
        </Link>
      </div>
      <h1 id="create-project-heading" className="text-2xl font-semibold tracking-tight">プロジェクトを作成</h1>
      <form noValidate className="grid gap-5 rounded-lg border border-border bg-card p-6" onSubmit={handleSubmit}>
        <label className="grid gap-1 text-sm font-medium">
          プロジェクト名 (name)
          <input
            className="min-h-10 rounded-md border border-border px-3 font-normal"
            value={name}
            onChange={(event) => setName(event.currentTarget.value)}
          />
          {fieldErrorsFor("name").map((msg, i) => (
            <span key={i} className="text-xs font-normal text-red-800">{msg}</span>
          ))}
        </label>

        <label className="grid gap-1 text-sm font-medium">
          開始 URL (start_url)
          <input
            className="min-h-10 rounded-md border border-border px-3 font-normal"
            value={startUrl}
            onChange={(event) => setStartUrl(event.currentTarget.value)}
            placeholder="https://shop.example.com/"
          />
          {fieldErrorsFor("start_url").map((msg, i) => (
            <span key={i} className="text-xs font-normal text-red-800">{msg}</span>
          ))}
        </label>

        <label className="grid gap-1 text-sm font-medium">
          許可ドメイン (allowed_api_domains・1 行 1 件)
          <textarea
            rows={4}
            className="rounded-md border border-border p-3 font-mono text-sm font-normal"
            value={allowedDomainsText}
            onChange={(event) => setAllowedDomainsText(event.currentTarget.value)}
            placeholder="api.shop.example.com"
          />
          {fieldErrorsFor("allowed_api_domains").map((msg, i) => (
            <span key={i} className="text-xs font-normal text-red-800">{msg}</span>
          ))}
        </label>

        <label className="grid gap-1 text-sm font-medium">
          許可する内部 CIDR (allowed_internal_cidrs・任意・1 行 1 件)
          <textarea
            rows={3}
            className="rounded-md border border-border p-3 font-mono text-sm font-normal"
            value={allowedCidrsText}
            onChange={(event) => setAllowedCidrsText(event.currentTarget.value)}
          />
          {fieldErrorsFor("allowed_internal_cidrs").map((msg, i) => (
            <span key={i} className="text-xs font-normal text-red-800">{msg}</span>
          ))}
        </label>

        <div className="grid gap-4 sm:grid-cols-3">
          <label className="grid gap-1 text-sm font-medium">
            送信レート (rate_limit_rps・任意)
            <input
              type="text"
              inputMode="decimal"
              className="min-h-10 rounded-md border border-border px-3 font-normal"
              value={rateLimitRps}
              onChange={(event) => setRateLimitRps(event.currentTarget.value)}
            />
            {fieldErrorsFor("rate_limit_rps").map((msg, i) => (
              <span key={i} className="text-xs font-normal text-red-800">{msg}</span>
            ))}
          </label>
          <label className="grid gap-1 text-sm font-medium">
            最大同時実行数 (max_concurrency・任意)
            <input
              type="text"
              inputMode="numeric"
              className="min-h-10 rounded-md border border-border px-3 font-normal"
              value={maxConcurrency}
              onChange={(event) => setMaxConcurrency(event.currentTarget.value)}
            />
            {fieldErrorsFor("max_concurrency").map((msg, i) => (
              <span key={i} className="text-xs font-normal text-red-800">{msg}</span>
            ))}
          </label>
          <label className="grid gap-1 text-sm font-medium">
            タイムアウト秒 (request_timeout_seconds・任意)
            <input
              type="text"
              inputMode="numeric"
              className="min-h-10 rounded-md border border-border px-3 font-normal"
              value={requestTimeout}
              onChange={(event) => setRequestTimeout(event.currentTarget.value)}
            />
            {fieldErrorsFor("request_timeout_seconds").map((msg, i) => (
              <span key={i} className="text-xs font-normal text-red-800">{msg}</span>
            ))}
          </label>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <label className="grid gap-1 text-sm font-medium">
            ソース zip ファイル (source_zip)
            <input
              type="file"
              accept=".zip,application/zip"
              className="text-sm font-normal"
              onChange={(event) => setSourceZip(event.currentTarget.files?.[0] ?? null)}
            />
            {sourceZip && (
              <span className="text-xs font-normal text-muted">
                {sourceZip.name} ({formatBytes(sourceZip.size)})
              </span>
            )}
            {fieldErrorsFor("source_zip").map((msg, i) => (
              <span key={i} className="text-xs font-normal text-red-800">{msg}</span>
            ))}
            {(isSourceZipCode || isGeneralFileCode) && (
              <span className="text-xs font-normal text-red-800">
                <code>{fileCode}</code>: {fileMessage}
              </span>
            )}
          </label>

          <label className="grid gap-1 text-sm font-medium">
            OpenAPI ファイル (openapi_yaml)
            <input
              type="file"
              accept=".yaml,.yml,.json"
              className="text-sm font-normal"
              onChange={(event) => setOpenapiYaml(event.currentTarget.files?.[0] ?? null)}
            />
            {openapiYaml && (
              <span className="text-xs font-normal text-muted">
                {openapiYaml.name} ({formatBytes(openapiYaml.size)})
              </span>
            )}
            {fieldErrorsFor("openapi_yaml").map((msg, i) => (
              <span key={i} className="text-xs font-normal text-red-800">{msg}</span>
            ))}
            {(isOpenapiCode || isGeneralFileCode) && (
              <span className="text-xs font-normal text-red-800">
                <code>{fileCode}</code>: {fileMessage}
              </span>
            )}
          </label>
        </div>

        {mutation.error && !pendingSubmit && (
          <ErrorPanel error={mutation.error} details={serverMapped.unmatched} />
        )}

        <div className="flex items-center gap-3">
          <Button type="submit" disabled={mutation.isPending}>
            {mutation.isPending ? "作成中…" : "内容を確認して作成"}
          </Button>
        </div>
      </form>

      <AlertDialog.Root
        open={pendingSubmit !== null}
        onOpenChange={(open) => {
          if (!open && !submitting.current) setPendingSubmit(null)
        }}
      >
        <AlertDialog.Portal>
          <AlertDialog.Overlay className="fixed inset-0 z-40 bg-slate-950/45" />
          <AlertDialog.Content className="fixed top-1/2 left-1/2 z-50 max-h-[90dvh] w-[calc(100%_-_2rem)] max-w-lg -translate-x-1/2 -translate-y-1/2 overflow-auto rounded-xl border border-border bg-card p-6 shadow-lg">
            <AlertDialog.Title className="text-lg font-semibold">プロジェクト作成の確認</AlertDialog.Title>
            <AlertDialog.Description className="mt-2 grid gap-2 text-sm leading-relaxed text-muted">
              <span>作成後はプロジェクト設定を変更できません。</span>
              <span>許可ドメイン (allowed_api_domains) が能動送信を許可する唯一の根拠です。</span>
            </AlertDialog.Description>
            {pendingSubmit && (
              <div className="mt-4 grid gap-3 rounded-md border border-border bg-background p-3 text-sm">
                <div>
                  <p className="text-xs font-medium text-muted">許可ドメイン (allowed_api_domains)</p>
                  <ul className="mt-1 list-disc pl-5 font-mono text-xs">
                    {pendingSubmit.metadata.allowed_api_domains.map((domain, index) => (
                      <li key={index}>{domain}</li>
                    ))}
                  </ul>
                </div>
                {pendingSubmit.metadata.allowed_internal_cidrs && (
                  <div>
                    <p className="text-xs font-medium text-muted">許可する内部 CIDR (allowed_internal_cidrs)</p>
                    <ul className="mt-1 list-disc pl-5 font-mono text-xs">
                      {pendingSubmit.metadata.allowed_internal_cidrs.map((cidr, index) => (
                        <li key={index}>{cidr}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
            <div className="mt-5 flex flex-wrap justify-end gap-2">
              <AlertDialog.Cancel asChild>
                <Button type="button" variant="outline" disabled={mutation.isPending}>戻って修正</Button>
              </AlertDialog.Cancel>
              <Button type="button" disabled={mutation.isPending} onClick={confirmSubmit}>
                {mutation.isPending ? "作成中…" : "作成を確定"}
              </Button>
            </div>
          </AlertDialog.Content>
        </AlertDialog.Portal>
      </AlertDialog.Root>
    </section>
  )
}
