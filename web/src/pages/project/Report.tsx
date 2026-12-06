import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useRef, useState } from "react"
import type { FormEvent } from "react"
import { useOutletContext } from "react-router"
import { ApiError } from "@/api/client"
import { downloadReport, generateReport } from "@/api/endpoints/report"
import { reportFormats } from "@/api/types"
import type { GenerateReportResponse, Project, ReportFormat } from "@/api/types"
import { tokenStore } from "@/auth/tokenStore"
import { ErrorPanel } from "@/components/ErrorPanel"
import { Button } from "@/components/ui/button"
import { getStateActions } from "@/domain/stateActions"
import { resolveReportFilename } from "@/lib/contentDisposition"
import { saveBlob } from "@/lib/download"
import { refreshOnInvalidState } from "@/lib/formErrors"
import { formatTime } from "@/lib/time"

const formatLabels: Record<ReportFormat, string> = {
  json: "JSON (json)",
  markdown: "Markdown (markdown)",
  html: "HTML (html)",
}

export function Report() {
  const project = useOutletContext<Project>()
  const { id, state } = project
  const actions = getStateActions(state)
  const queryClient = useQueryClient()

  const [selectedFormats, setSelectedFormats] = useState<ReportFormat[]>([...reportFormats])
  const [formatError, setFormatError] = useState("")
  const [generated, setGenerated] = useState<GenerateReportResponse | null>(null)
  const [downloadError, setDownloadError] = useState<{ error: unknown; message?: string } | null>(null)
  const [downloadingFormat, setDownloadingFormat] = useState<ReportFormat | null>(null)
  const submitting = useRef(false)

  const generateMutation = useMutation({
    mutationFn: (formats: ReportFormat[]) => generateReport(id, formats),
    onMutate: () => tokenStore.getRevision(),
    onSuccess: async (result, _, revision) => {
      if (revision !== tokenStore.getRevision()) return
      setGenerated(result)
      setDownloadError(null)
      await queryClient.invalidateQueries({ queryKey: ["project", id], exact: true })
      void queryClient.invalidateQueries({ queryKey: ["projects"] })
    },
    onError: (error, _, revision) => {
      if (revision !== tokenStore.getRevision()) return
      refreshOnInvalidState(queryClient, id, error)
    },
    onSettled: () => {
      submitting.current = false
    },
  })

  const downloadMutation = useMutation({
    mutationFn: async (format: ReportFormat) => {
      const { data, contentDisposition } = await downloadReport(id, format)
      const filename = resolveReportFilename(contentDisposition, id, format)
      saveBlob(data, filename)
      return filename
    },
    onMutate: (format) => {
      setDownloadingFormat(format)
      setDownloadError(null)
      return { revision: tokenStore.getRevision(), format }
    },
    onError: (error, format, ctx) => {
      if (ctx?.revision !== tokenStore.getRevision()) return
      if (error instanceof ApiError && error.status === 404) {
        setDownloadError({
          error,
          message: `最新世代に ${formatLabels[format]} 形式のレポートはありません。`,
        })
      } else {
        setDownloadError({ error })
      }
    },
    onSettled: () => {
      setDownloadingFormat(null)
    },
  })

  function handleGenerate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!actions.generateReport || submitting.current || generateMutation.isPending) return
    if (selectedFormats.length === 0) {
      setFormatError("1 つ以上の形式を選択してください。")
      return
    }
    setFormatError("")
    generateMutation.reset()
    submitting.current = true
    generateMutation.mutate(selectedFormats)
  }

  const isInProgressConflict =
    generateMutation.error instanceof ApiError &&
    generateMutation.error.status === 409 &&
    generateMutation.error.code === "report_in_progress"

  return (
    <section className="grid min-w-0 gap-5" aria-labelledby="report-heading">
      <h2 id="report-heading" className="text-lg font-semibold">レポート</h2>

      <form className="grid gap-4 rounded-lg border border-border bg-card p-5" onSubmit={handleGenerate}>
        <h3 className="text-base font-semibold">レポートの生成</h3>
        {!actions.generateReport && (
          <p className="text-sm text-muted">
            現在の状態 ({state}) ではレポートを生成できません。検証完了後（reporting / done）に利用できます。
          </p>
        )}

        <fieldset className="flex flex-wrap gap-4 text-sm">
          <legend className="mb-2 text-xs font-medium text-muted">出力形式（1 つ以上選択）</legend>
          {reportFormats.map((format) => (
            <label key={format} className="flex items-center gap-2">
              <input
                type="checkbox"
                disabled={!actions.generateReport || generateMutation.isPending}
                checked={selectedFormats.includes(format)}
                onChange={(event) => {
                  const checked = event.currentTarget.checked
                  setSelectedFormats((prev) =>
                    checked ? [...prev, format] : prev.filter((item) => item !== format),
                  )
                }}
              />
              <span>{formatLabels[format]}</span>
            </label>
          ))}
        </fieldset>

        {formatError && <ErrorPanel message={formatError} />}

        <div>
          <Button type="submit" disabled={!actions.generateReport || generateMutation.isPending}>
            {generateMutation.isPending ? "レポートを生成中…" : "レポートを生成"}
          </Button>
        </div>

        {generateMutation.isPending && (
          <p role="status" className="rounded bg-blue-50 p-3 text-sm text-blue-950">
            レポートを生成しています…完了まで数分かかる場合があります。
          </p>
        )}

        {generateMutation.error && (
          <ErrorPanel
            error={generateMutation.error}
            message={
              isInProgressConflict
                ? "他のレポート生成が実行中です。完了するまでお待ちください。"
                : undefined
            }
          />
        )}
      </form>

      {generated && (
        <section
          role="status"
          className="grid gap-3 rounded-lg border border-emerald-200 bg-emerald-50 p-5 text-sm text-emerald-950"
          aria-label="レポート生成結果"
        >
          <p className="font-semibold">レポートを生成しました（世代: {generated.generation}）</p>
          <dl className="grid gap-3 text-xs sm:grid-cols-3">
            <div>
              <dt className="text-emerald-900">世代番号 (generation)</dt>
              <dd className="font-semibold tabular-nums">{generated.generation}</dd>
            </div>
            <div>
              <dt className="text-emerald-900">生成日時 (generated_at)</dt>
              <dd className="tabular-nums">{formatTime(generated.generated_at)}</dd>
            </div>
            <div>
              <dt className="text-emerald-900">生成者 (generated_by)</dt>
              <dd className="break-words">{generated.generated_by}</dd>
            </div>
            <div>
              <dt className="text-emerald-900">生成形式 (formats)</dt>
              <dd className="font-mono">{generated.formats.join(", ")}</dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="text-emerald-900">判定別件数 (counts)</dt>
              <dd className="tabular-nums">
                vulnerable: {generated.counts.vulnerable} / inconclusive: {generated.counts.inconclusive} / not_vulnerable: {generated.counts.not_vulnerable}
              </dd>
            </div>
          </dl>
        </section>
      )}

      <section className="grid gap-3 rounded-lg border border-border bg-card p-5" aria-labelledby="download-heading">
        <h3 id="download-heading" className="text-base font-semibold">レポートのダウンロード</h3>
        <p className="text-xs text-muted">
          レポートは認証付きで取得し、ファイルとして保存します（コンソール内には描画しません）。
        </p>
        {!actions.downloadReport ? (
          <p className="text-sm text-muted">レポートのダウンロードは状態が done のときに利用できます。</p>
        ) : (
          <div className="flex flex-wrap gap-3">
            {reportFormats.map((format) => (
              <Button
                key={format}
                type="button"
                variant="outline"
                disabled={downloadingFormat !== null}
                onClick={() => downloadMutation.mutate(format)}
              >
                {downloadingFormat === format
                  ? `${formatLabels[format]} を取得中…`
                  : `${formatLabels[format]} をダウンロード`}
              </Button>
            ))}
          </div>
        )}
        {downloadError && <ErrorPanel error={downloadError.error} message={downloadError.message} />}
      </section>
    </section>
  )
}
