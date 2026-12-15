import { confirmAction } from '@/components/ui/ConfirmationHost'
import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useAuthStore } from '@/stores/auth'
import api from '@/lib/api'
import toast from 'react-hot-toast'
import { LayoutTemplate, RotateCcw } from 'lucide-react'
import { Button, Card, PageHeader, Spinner, AlertBanner, Badge , Textarea } from '@/components/ui'

interface LoginTemplateInfo {
  has_custom_template: boolean
  compatible: boolean
  diagnostic?: string
  can_publish: boolean
}

export default function LoginTemplatePage() {
  const orgId = useAuthStore((s) => s.orgId)
  return <Editor key={orgId} orgId={orgId} />
}

function problem(err: unknown) {
  const d = (err as { response?: { data?: { message?: string, error?: string } | string } })?.response?.data
  return typeof d === 'string' ? d : d?.message ?? d?.error ?? 'Check permissions and presentation fields'
}

function Editor({ orgId }: { orgId?: string | null }) {
  const qc = useQueryClient()
  const [html, setHtml] = useState('')
  const [isDirty, setIsDirty] = useState(false)

  const { data, isLoading } = useQuery<LoginTemplateInfo>({
    queryKey: ['login-template', orgId],
    queryFn: () => api.get(`/organizations/${orgId}/login-template`).then((r) => r.data),
    enabled: !!orgId,
  })

  // Load the raw template so the editor shows the full content
  const { data: rawData, isLoading: rawLoading } = useQuery<string>({
    queryKey: ['login-template-raw', orgId],
    queryFn: () =>
      api
        .get(`/organizations/${orgId}/login-template/raw`, { responseType: 'text' })
        .then((r) => r.data as string)
        .catch(() => ''),
    enabled: !!orgId && !!data?.has_custom_template,
  })

  useEffect(() => {
    if (rawData !== undefined && !isDirty) setHtml(rawData)
  }, [rawData, isDirty])

  useEffect(() => {
    if (data && !data.has_custom_template && !isDirty) setHtml('')
  }, [data, isDirty])

  const preview = useMutation({
    mutationFn: (source: string) => api.post(`/organizations/${orgId}/login-template/preview`, { html: source })
      .then((r) => ({ source, fragment: r.data.html as string })),
  })

  const save = useMutation({
    mutationFn: (body: { html: string }) =>
      api.put(`/organizations/${orgId}/login-template`, body).then((r) => r.data),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['login-template', orgId] })
      qc.invalidateQueries({ queryKey: ['login-template-raw', orgId] })
      toast.success('Presentation published')
      setIsDirty(false)
    },
    onError: (err: unknown) => {
      toast.error(problem(err))
    },
  })

  const remove = useMutation({
    mutationFn: () => api.delete(`/organizations/${orgId}/login-template`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['login-template', orgId] })
      qc.invalidateQueries({ queryKey: ['login-template-raw', orgId] })
      toast.success('Reverted to built-in login page')
      setHtml('')
      setIsDirty(false)
    },
    onError: () => toast.error('Failed to revert template'),
  })

  if (isLoading) return <Spinner />

  return (
    <div className="space-y-6">
      <PageHeader
        title="Custom Login Template"
        subtitle="Publish a presentation above the built-in sign-in form."
        action={
          data?.has_custom_template && data.compatible ? (
            <Badge variant="green">Custom template active</Badge>
          ) : (
            <Badge variant="gray">Using built-in login page</Badge>
          )
        }
      />

      {data?.diagnostic && <AlertBanner variant="warning">
        Built-in login is active. Original source retained. {data.diagnostic} Edit, preview and republish to restore the layout.
      </AlertBanner>}
      <AlertBanner variant="warning">
        Use sections, headings, lists, localized text and inline layout styles. Images use <code>{'{{.LogoURL}}'}</code>.
        Clavex owns forms and navigation. Scripts, links, event handlers and template logic are unavailable.
        {!data?.can_publish && ' Publishing and removal require branding:write and login_templates:write.'}
      </AlertBanner>
      <Card className="p-6 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <LayoutTemplate size={18} style={{ color: "var(--clavex-accent, var(--ui-success-text))" }} />
            <p className="text-sm font-semibold">HTML template</p>
          </div>
          <div className="flex items-center gap-1.5 text-xs" style={{ color: 'var(--clavex-ink-subtle)' }}>
            {html.length.toLocaleString()} chars
            {html.length > 256 * 1024 && (
              <span className="text-red-500 ml-1">· exceeds 256 KB limit</span>
            )}
          </div>
        </div>

        <Textarea
          className="w-full rounded-lg px-4 py-3 font-mono text-xs resize-y outline-none"
          style={{
            minHeight: 360,
            border: '0.5px solid var(--clavex-border)',
            background: "var(--clavex-dark, var(--ui-nav))",
            color: "var(--ui-nav-text)",
            lineHeight: 1.6,
          }}
          placeholder={'<section lang="en"><h2 style="color:{{.PrimaryColor}}">Welcome to {{.CompanyName}}</h2></section>'}
          disabled={rawLoading || save.isPending || remove.isPending}
          value={rawLoading && !isDirty ? '⏳ Loading…' : html}
          onChange={(e) => { setHtml(e.target.value); setIsDirty(true); preview.reset() }}
          spellCheck={false}
        />

        <div className="flex items-center justify-between pt-1">
          {data?.has_custom_template && data.can_publish && (
            <Button
              variant="danger"
              size="sm"
              onClick={async () => { if ((await confirmAction('Delete the stored layout source and return to built-in login?'))) remove.mutate() }}
              loading={remove.isPending}
            >
              <RotateCcw size={14} /> Revert to default
            </Button>
          )}
          <Button variant="secondary" disabled={!html.trim()} loading={preview.isPending} onClick={() => preview.mutate(html)}>
            Validate and preview
          </Button>
          <Button
            onClick={() => save.mutate({ html })}
            loading={save.isPending}
            disabled={!data?.can_publish || !html.trim() || remove.isPending}
          >
            Publish layout
          </Button>
        </div>
        {preview.isError && <AlertBanner variant="warning">{problem(preview.error)}</AlertBanner>}
        {preview.data?.source === html && (
          <iframe title="Validated presentation preview" sandbox="" referrerPolicy="no-referrer"
            className="w-full rounded-lg" srcDoc={preview.data.fragment} />
        )}
      </Card>

      <Card className="p-5">
        <p className="text-xs font-semibold uppercase tracking-wide mb-3" style={{ color: 'var(--clavex-ink-subtle)' }}>
          Available template variables
        </p>
        <div className="grid grid-cols-2 gap-x-6 gap-y-1 text-xs font-mono">
          {[
            ['{{.CompanyName}}', 'Company name'],
            ['{{.WelcomeTitle}}', 'Welcome heading'],
            ['{{.WelcomeSubtitle}}', 'Welcome text'],
            ['{{.OrgName}}', 'Organization display name'],
            ['{{.OrgSlug}}', 'Organization URL slug'],
            ['{{.LogoURL}}', 'Branded logo URL (may be empty)'],
            ['{{.PrimaryColor}}', 'Branded primary color hex'],
            ['{{.ClientName}}', 'Requesting application name'],
          ].map(([v, desc]) => (
            <div key={v} className="flex gap-3 py-1" style={{ borderBottom: '0.5px solid var(--clavex-border)' }}>
              <span style={{ color: 'var(--ui-action)' }}>{v}</span>
              <span style={{ color: 'var(--clavex-ink-subtle)' }}>{desc}</span>
            </div>
          ))}
        </div>
      </Card>
    </div>
  )
}
