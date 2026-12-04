import { confirmAction } from '@/components/ui/ConfirmationHost'
import { Textarea, Button, Input , Card , DialogSurface, PageHeader } from '@/components/ui'
import { useState, useEffect, useCallback, CSSProperties } from 'react'
import { useAuthStore } from '@/stores/auth'
import api from '@/lib/api'
import toast from 'react-hot-toast'
import { Globe, RefreshCw, Trash2, ShieldCheck, UploadCloud, RotateCcw, Plus, Info } from 'lucide-react'

// ── Types ─────────────────────────────────────────────────────────────────────

interface CustomDomain {
  id: string
  domain: string
  status: 'pending' | 'active' | 'failed'
  cert_source: 'acme' | 'byo'
  cert_expiry?: string
  created_at: string
}

interface VerifyResult {
  status: string
  expected_cname?: string
  resolved_cname?: string
  message?: string
}

// ── Styles ────────────────────────────────────────────────────────────────────

const mono: CSSProperties = { fontFamily: "'IBM Plex Mono', monospace" }

const card = (extra?: CSSProperties): CSSProperties => ({
  background: 'var(--clavex-panel)',
  border: '0.5px solid var(--clavex-border)',
  borderRadius: 12,
  padding: 20,
  ...extra,
})

const label: CSSProperties = {
  fontSize: 11, fontWeight: 700, textTransform: 'uppercase',
  letterSpacing: '0.08em', color: 'var(--ui-muted)',
}

const input: CSSProperties = {
  background: 'var(--ui-surface)', border: '0.5px solid var(--clavex-border)',
  borderRadius: 8, padding: '9px 12px', color: 'var(--clavex-ink)', fontSize: 14, width: '100%',
}

const btn = (extra?: CSSProperties): CSSProperties => ({
  display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, fontWeight: 600,
  background: 'var(--clavex-panel)', border: '0.5px solid var(--clavex-border)',
  borderRadius: 8, padding: '7px 12px', color: 'var(--clavex-ink)', cursor: 'pointer',
  ...extra,
})

const STATUS: Record<string, { bg: string; fg: string; label: string }> = {
  active: { bg: 'rgba(93,202,165,0.14)', fg: 'var(--ui-action)', label: 'Active' },
  pending: { bg: 'rgba(245,200,66,0.16)', fg: 'var(--ui-warning-text)', label: 'Pending' },
  failed: { bg: 'rgba(232,90,106,0.14)', fg: 'var(--ui-danger-text)', label: 'Failed' },
}

// ── Cert upload modal ─────────────────────────────────────────────────────────

function CertModal({ domain, orgId, onClose, onDone }: {
  domain: CustomDomain; orgId: string; onClose: () => void; onDone: () => void
}) {
  const [cert, setCert] = useState('')
  const [key, setKey] = useState('')
  const [busy, setBusy] = useState(false)

  async function submit() {
    if (!cert.trim() || !key.trim()) { toast.error('Certificate and private key are required'); return }
    setBusy(true)
    try {
      await api.put(`/organizations/${orgId}/custom-domains/${domain.id}/certificate`, {
        cert_pem: cert, key_pem: key,
      })
      toast.success('Certificate uploaded')
      onDone()
    } catch (e: unknown) {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message
      toast.error(msg || 'Certificate upload failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <DialogSurface open title={<>Upload certificate for {domain.domain}</>} onClose={onClose} size="lg">
      <Card onClick={e => e.stopPropagation()} style={card({ maxWidth: 620, width: '100%' })}>
        <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--clavex-bright)', marginBottom: 4 }}>
          Upload certificate for {domain.domain}
        </h2>
        <p style={{ fontSize: 12, color: 'var(--ui-muted)', marginBottom: 16 }}>
          Paste the full certificate chain (leaf + intermediates) and private key. The key is encrypted at rest.
        </p>
        <Textarea label="Certificate (PEM)" value={cert} onChange={e => setCert(e.target.value)} rows={5}
          placeholder="-----BEGIN CERTIFICATE-----" style={{ ...input, ...mono, fontSize: 12, resize: 'vertical', marginBottom: 12 }} />
        <Textarea label="Private key (PEM)" value={key} onChange={e => setKey(e.target.value)} rows={5}
          placeholder="-----BEGIN PRIVATE KEY-----" style={{ ...input, ...mono, fontSize: 12, resize: 'vertical', marginBottom: 16 }} />
        <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
          <Button variant="secondary" onClick={onClose} style={btn()}>Cancel</Button>
          <Button variant="secondary" onClick={submit} disabled={busy}
            style={btn({ background: 'var(--ui-action)', color: 'var(--clavex-dark)', border: 'none' })}>
            <UploadCloud size={13} /> Upload
          </Button>
        </div>
      </Card>
    </DialogSurface>
  )
}

// ── Main page ─────────────────────────────────────────────────────────────────

export default function CustomDomains() {
  const orgId = useAuthStore(s => s.orgId)
  const [domains, setDomains] = useState<CustomDomain[]>([])
  const [loading, setLoading] = useState(false)
  const [newDomain, setNewDomain] = useState('')
  const [certFor, setCertFor] = useState<CustomDomain | null>(null)
  const [verifyInfo, setVerifyInfo] = useState<Record<string, VerifyResult>>({})

  const load = useCallback(async (signal?: AbortSignal) => {
    if (!orgId) return
    setLoading(true)
    try {
      const res = await api.get<CustomDomain[]>(`/organizations/${orgId}/custom-domains`, { signal })
      if (!signal?.aborted) setDomains(res.data)
    } catch {
      if (signal?.aborted) return
      toast.error('Unable to load domains')
    } finally {
      if (!signal?.aborted) setLoading(false)
    }
  }, [orgId])

  useEffect(() => {
    const controller = new AbortController()
    void load(controller.signal)
    return () => controller.abort()
  }, [load])

  async function addDomain() {
    const d = newDomain.trim().toLowerCase()
    if (!d) return
    try {
      await api.post(`/organizations/${orgId}/custom-domains`, { domain: d })
      setNewDomain('')
      toast.success('Domain added')
      load()
    } catch (e: unknown) {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message
      toast.error(msg || 'Unable to add domain')
    }
  }

  async function verify(id: string) {
    try {
      const res = await api.post<VerifyResult>(`/organizations/${orgId}/custom-domains/${id}/verify`, {})
      setVerifyInfo(v => ({ ...v, [id]: res.data }))
      if (res.data.status === 'active') toast.success('Domain verified')
      else toast.error('Verification failed')
      load()
    } catch (e: unknown) {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message
      toast.error(msg || 'Verification unavailable')
    }
  }

  async function revertCert(id: string) {
    try {
      await api.delete(`/organizations/${orgId}/custom-domains/${id}/certificate`)
      toast.success('Automatic certificate (ACME) restored')
      load()
    } catch { toast.error('Operation failed') }
  }

  async function remove(id: string) {
    if (!(await confirmAction('Remove this domain?'))) return
    const domain = domains.find(d => d.id === id)
    let fallback: string | undefined
    if (domain?.status === 'active') {
      const answer = window.prompt(
        "Before removing an active domain, verify access through the tenant's canonical URL. Enter that URL to confirm the fallback."
      )
      if (answer === null) return
      fallback = answer.trim()
      if (!fallback) {
        toast.error("Confirm the tenant's canonical URL")
        return
      }
    }
    try {
      await api.delete(`/organizations/${orgId}/custom-domains/${id}`, fallback
        ? { headers: { 'X-Clavex-Confirm-Fallback': fallback } }
        : undefined)
      toast.success('Domain removed')
      load()
    } catch (e: unknown) {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message
      toast.error(msg || 'Removal failed')
      load()
    }
  }

  return (
    <div style={{ padding: 24, maxWidth: 900, margin: '0 auto' }}>
      <PageHeader title="Custom Domains" subtitle="Use your own domain (e.g. auth.example.com) with an automatic or supplied certificate."
        icon={<Globe size={22} style={{color:'var(--ui-action)'}}/>}
        action={<Button variant="secondary" onClick={() => { void load() }} disabled={loading} style={btn()}>
          <RefreshCw size={13} className={loading ? 'animate-spin' : ''} /> Refresh
        </Button>}/>


      {/* Add domain */}
      <Card className="ui-inline-actions" style={card({ marginBottom: 20, display: 'flex', gap: 10, alignItems: 'center' })}>
        <Input aria-label="Custom domain hostname" value={newDomain} onChange={e => setNewDomain(e.target.value)}
          onKeyDown={e => e.key === 'Enter' && addDomain()}
          placeholder="auth.example.com" style={input} />
        <Button variant="secondary" onClick={addDomain}
          style={btn({ background: 'var(--ui-action)', color: 'var(--clavex-dark)', border: 'none', flexShrink: 0 })}>
          <Plus size={14} /> Add domain
        </Button>
      </Card>

      {/* Domain list */}
      {domains.length === 0 && (
        <Card style={card({ textAlign: 'center', padding: 40, color: 'var(--ui-muted)', fontSize: 13 })}>
          No custom domains yet. Add one above.
        </Card>
      )}

      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        {domains.map(d => {
          const st = STATUS[d.status] ?? STATUS.pending
          const vi = verifyInfo[d.id]
          return (
            <Card key={d.id} style={card()}>
              <div className="flex items-center justify-between flex-wrap gap-3">
                <div>
                  <div style={{ ...mono, fontSize: 15, color: 'var(--clavex-bright)', fontWeight: 600 }}>{d.domain}</div>
                  <div className="flex items-center gap-2" style={{ marginTop: 6 }}>
                    <span style={{ padding: '3px 10px', borderRadius: 999, fontSize: 11, fontWeight: 700, background: st.bg, color: st.fg }}>
                      {st.label}
                    </span>
                    <span style={{ ...label, fontSize: 10 }}>
                      {d.cert_source === 'byo' ? 'Supplied certificate' : 'Automatic certificate'}
                    </span>
                  </div>
                </div>
                <div className="flex items-center gap-2 flex-wrap">
                  {d.status !== 'active' && (
                    <Button variant="secondary" onClick={() => verify(d.id)} style={btn()}><ShieldCheck size={13} /> Verify</Button>
                  )}
                  <Button variant="secondary" onClick={() => setCertFor(d)} style={btn()}><UploadCloud size={13} /> Certificate</Button>
                  {d.cert_source === 'byo' && (
                    <Button variant="primary" onClick={() => revertCert(d.id)} style={btn()}><RotateCcw size={13} /> Auto (ACME)</Button>
                  )}
                  <Button aria-label="Remove item" variant="danger" onClick={() => remove(d.id)} style={btn({ color: "var(--ui-danger-text)" })}><Trash2 size={13} /></Button>
                </div>
              </div>

              {/* CNAME instruction after a failed verify */}
              {vi && vi.status !== 'active' && vi.expected_cname && (
                <Card style={{ marginTop: 14, padding: 12, background: 'var(--ui-surface)', borderRadius: 8,
                  border: '0.5px solid var(--clavex-border)', fontSize: 12, color: 'var(--ui-muted)' }}>
                  <div className="flex items-start gap-2">
                    <Info size={14} style={{ flexShrink: 0, marginTop: 1 }} />
                    <div>
                      Create a CNAME record: <span style={mono}>{d.domain}</span> →{' '}
                      <span style={{ ...mono, color: 'var(--clavex-ink)' }}>{vi.expected_cname}</span>, then try again.
                      {vi.resolved_cname && <> (currently points to <span style={mono}>{vi.resolved_cname || '—'}</span>)</>}
                    </div>
                  </div>
                </Card>
              )}
            </Card>
          )
        })}
      </div>

      {certFor && (
        <CertModal domain={certFor} orgId={orgId!} onClose={() => setCertFor(null)}
          onDone={() => { setCertFor(null); load() }} />
      )}
    </div>
  )
}
