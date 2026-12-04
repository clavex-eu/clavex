import { confirmAction } from '@/components/ui/ConfirmationHost'
import { Input, Button , Card } from '@/components/ui'
import { useState, useEffect } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useAuthStore } from '@/stores/auth'
import api from '@/lib/api'
import toast from 'react-hot-toast'
import {
  Router, Eye, EyeOff, ClipboardCopy, RotateCw, Trash2, RefreshCw,
} from 'lucide-react'

// ── Styles (same shape as PAM.tsx) ─────────────────────────────────────────────

const card: React.CSSProperties = {
  background: 'var(--ui-surface)',
  border: '0.5px solid var(--clavex-border)',
  borderRadius: 12,
  padding: '20px 24px',
}

const btn = (variant: 'primary' | 'danger' | 'ghost' = 'primary'): React.CSSProperties => ({
  display: 'inline-flex', alignItems: 'center', gap: 6,
  padding: '6px 14px', borderRadius: 8, fontSize: 13, fontWeight: 600,
  border: 'none', cursor: 'pointer',
  background: variant === 'primary' ? 'var(--ui-action)'
    : variant === 'danger' ? 'var(--clavex-danger)'
    : 'transparent',
  color: variant === 'ghost' ? 'var(--clavex-text)' : "var(--ui-surface)",
  outline: variant === 'ghost' ? '0.5px solid var(--clavex-border)' : 'none',
})

const inp: React.CSSProperties = {
  width: '100%', padding: '8px 12px', borderRadius: 8, fontSize: 13,
  border: '0.5px solid var(--clavex-border)',
  background: 'var(--ui-surface)', color: 'var(--clavex-text)',
  outline: 'none',
}

const label: React.CSSProperties = {
  display: 'block', fontSize: 12, fontWeight: 600,
  color: 'var(--ui-muted)', marginBottom: 4,
}

// ── Types ─────────────────────────────────────────────────────────────────────

interface DeviceCAConfig {
  org_id: string
  vault_addr: string
  vault_mount: string
  vault_role: string
  ca_certificate_pem?: string
  cert_ttl_seconds: number
  renewal_window_seconds: number
  bootstrap_secret_ttl_seconds: number
  rotation_policy: string
  rotation_interval_days?: number
  created_at: string
  updated_at: string
}

interface EnrollmentSecretResult {
  enrollment_secret_id: string
  device_id: string
  bootstrap_secret: string
  expires_at: string
}

export default function DeviceCAPage() {
  const orgId = useAuthStore(s => s.orgId)
  const qc = useQueryClient()
  const [showCert, setShowCert] = useState(false)
  const [showEnrollForm, setShowEnrollForm] = useState(false)
  const [enrollResult, setEnrollResult] = useState<EnrollmentSecretResult | null>(null)
  const [form, setForm] = useState({
    vault_addr: '', vault_token: '', vault_mount: '',
    vault_role: '', cert_ttl_seconds: 604800,
    renewal_window_seconds: 172800, bootstrap_secret_ttl_seconds: 259200,
  })
  const [enrollForm, setEnrollForm] = useState({ device_id: '', fleet_id: '' })

  const { data: cfg, isLoading } = useQuery<DeviceCAConfig | null>({
    queryKey: ['device-ca', orgId],
    enabled: !!orgId,
    queryFn: () => api.get(`/organizations/${orgId}/devices/ca`).then(r => r.data)
      .catch((e: { response?: { status?: number } }) => e?.response?.status === 404 ? null : Promise.reject(e)),
  })

  // Sync the form from the loaded config — vault_addr/mount/role/TTLs are
  // real fields the user can leave untouched on an update; only vault_token
  // (never returned by the API) always starts blank and must be retyped.
  useEffect(() => {
    if (!cfg) return
    setForm(f => ({
      ...f,
      vault_addr: cfg.vault_addr,
      vault_mount: cfg.vault_mount,
      vault_role: cfg.vault_role,
      cert_ttl_seconds: cfg.cert_ttl_seconds,
      renewal_window_seconds: cfg.renewal_window_seconds,
      bootstrap_secret_ttl_seconds: cfg.bootstrap_secret_ttl_seconds,
    }))
  }, [cfg])

  const upsertMut = useMutation({
    mutationFn: (body: typeof form) => api.put(`/organizations/${orgId}/devices/ca`, body).then(r => r.data),
    onSuccess: () => { toast.success('Device CA configured'); qc.invalidateQueries({ queryKey: ['device-ca', orgId] }) },
    onError: () => toast.error('Failed to save Device CA config'),
  })

  const deleteMut = useMutation({
    mutationFn: () => api.delete(`/organizations/${orgId}/devices/ca`),
    onSuccess: () => { toast.success('Device CA removed'); qc.invalidateQueries({ queryKey: ['device-ca', orgId] }) },
    onError: () => toast.error('Failed to delete'),
  })

  const enrollSecretMut = useMutation({
    mutationFn: (body: typeof enrollForm) =>
      api.post(`/organizations/${orgId}/devices/${body.device_id}/enrollment-secrets`,
        body.fleet_id ? { fleet_id: body.fleet_id } : {}).then(r => r.data),
    onSuccess: (data) => setEnrollResult(data),
    onError: () => toast.error('Failed to create enrollment secret'),
  })

  if (!orgId) return null

  return (
    <div style={{ padding: '28px 32px', maxWidth: 1100 }}>
      {/* Header */}
      <div style={{ marginBottom: 24 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 6 }}>
          <Router size={22} style={{ color: 'var(--ui-action)' }} />
          <h1 style={{ fontSize: 20, fontWeight: 800, margin: 0 }}>Device CA</h1>
        </div>
        <p style={{ fontSize: 13, color: 'var(--ui-muted)', margin: 0 }}>
          mTLS device identity for IoT fleets · Vault-backed X.509 CA · One-time bootstrap enrollment
        </p>
      </div>

      {isLoading ? (
        <p style={{ color: 'var(--ui-muted)', fontSize: 13 }}>Loading…</p>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          {/* Differentiator callout */}
          <div style={{ background: 'color-mix(in srgb, var(--ui-action) 7.06%, transparent)', border: '1px solid color-mix(in srgb, var(--ui-action) 18.82%, transparent)',
            borderRadius: 10, padding: '12px 16px' }}>
            <p style={{ fontSize: 13, fontWeight: 600, margin: '0 0 4px' }}>Machine Identity for IoT Fleets — No Venafi Required</p>
            <p style={{ fontSize: 12, color: 'var(--ui-muted)', margin: 0 }}>
              Clavex issues short-lived X.509 device certificates via HashiCorp Vault's PKI secrets engine. Devices
              enroll once with a one-time bootstrap secret, then renew themselves via mTLS — no proprietary agent,
              no manual cert distribution.
            </p>
          </div>

          {/* Config form */}
          <Card style={card}>
            <h3 style={{ fontSize: 14, fontWeight: 700, marginBottom: 16 }}>
              {cfg ? 'Update Vault Device CA Config' : 'Configure Vault Device CA'}
            </h3>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
              <div>
                <span style={label}>Vault Address</span>
                <Input style={inp} placeholder="https://vault.internal.example.com"
                  value={form.vault_addr}
                  onChange={e => setForm(f => ({ ...f, vault_addr: e.target.value }))} />
              </div>
              <div>
                <span style={label}>Vault Token (encrypted at rest)</span>
                <Input style={inp} type="password" placeholder="hvs.XXXXXXXX"
                  autoComplete="new-password" name="clavex-device-vault-token"
                  value={form.vault_token}
                  onChange={e => setForm(f => ({ ...f, vault_token: e.target.value }))} />
              </div>
              <div>
                <span style={label}>PKI Mount (default: pki-device-&lt;org&gt;)</span>
                <Input style={inp} placeholder="pki-device-a1b2c3d4" value={form.vault_mount}
                  onChange={e => setForm(f => ({ ...f, vault_mount: e.target.value }))} />
              </div>
              <div>
                <span style={label}>Vault Role</span>
                <Input style={inp} placeholder="clavex-device" value={form.vault_role}
                  onChange={e => setForm(f => ({ ...f, vault_role: e.target.value }))} />
              </div>
              <div>
                <span style={label}>Certificate TTL (seconds)</span>
                <Input aria-label="Certificate lifetime (seconds)" style={inp} type="number" min={60} value={form.cert_ttl_seconds}
                  onChange={e => setForm(f => ({ ...f, cert_ttl_seconds: parseInt(e.target.value) || 604800 }))} />
              </div>
              <div>
                <span style={label}>Renewal Window (seconds)</span>
                <Input aria-label="Renewal window (seconds)" style={inp} type="number" min={60} value={form.renewal_window_seconds}
                  onChange={e => setForm(f => ({ ...f, renewal_window_seconds: parseInt(e.target.value) || 172800 }))} />
              </div>
              <div>
                <span style={label}>Bootstrap Secret TTL (seconds)</span>
                <Input aria-label="Bootstrap secret lifetime (seconds)" style={inp} type="number" min={60} value={form.bootstrap_secret_ttl_seconds}
                  onChange={e => setForm(f => ({ ...f, bootstrap_secret_ttl_seconds: parseInt(e.target.value) || 259200 }))} />
              </div>
            </div>
            <div style={{ display: 'flex', gap: 8, marginTop: 14 }}>
              <Button variant="primary" style={btn('primary')} onClick={() => upsertMut.mutate(form)} disabled={upsertMut.isPending}>
                {upsertMut.isPending ? 'Saving…' : 'Save'}
              </Button>
              {cfg && (
                <Button variant="danger" style={{ ...btn('ghost'), color: 'var(--clavex-danger)' }}
                  onClick={async () => { if ((await confirmAction('Remove Device CA config?'))) deleteMut.mutate() }}>
                  <Trash2 size={13} /> Remove
                </Button>
              )}
            </div>
          </Card>

          {cfg && (
            <>
              {/* CA Certificate */}
              <Card style={card}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8 }}>
                  <h3 style={{ fontSize: 14, fontWeight: 700, margin: 0 }}>CA Certificate</h3>
                  <div style={{ display: 'flex', gap: 6 }}>
                    <Button  variant="secondary" style={btn('ghost')} onClick={() => setShowCert(v => !v)}>
                      {showCert ? <EyeOff size={13} /> : <Eye size={13} />}
                      {showCert ? 'Hide' : 'Show'}
                    </Button>
                    <Button variant="secondary" style={btn('ghost')} onClick={() => {
                      if (!cfg.ca_certificate_pem) return
                      navigator.clipboard.writeText(cfg.ca_certificate_pem)
                      toast.success('CA certificate copied')
                    }}>
                      <ClipboardCopy size={13} /> Copy
                    </Button>
                    <Button variant="primary" style={btn('ghost')} onClick={() => {
                      qc.invalidateQueries({ queryKey: ['device-ca', orgId] })
                      toast.success('Refreshed')
                    }}>
                      <RotateCw size={13} /> Refresh
                    </Button>
                  </div>
                </div>
                {showCert && cfg.ca_certificate_pem && (
                  <pre style={{ fontFamily: 'monospace', fontSize: 11, background: 'var(--ui-surface)',
                    border: '0.5px solid var(--clavex-border)', borderRadius: 6, padding: '10px 12px',
                    overflowX: 'auto', margin: 0, color: 'var(--clavex-text)' }}>
                    {cfg.ca_certificate_pem}
                  </pre>
                )}
                <div style={{ marginTop: 12, background: "var(--ui-surface-muted)", borderRadius: 8, padding: '10px 14px' }}>
                  <p style={{ fontSize: 12, fontWeight: 600, margin: '0 0 4px' }}>Broker Trust Store Setup (one-time)</p>
                  <pre style={{ fontSize: 11, fontFamily: 'monospace', margin: 0, whiteSpace: 'pre-wrap', color: 'var(--ui-muted)' }}>
{`# Fetch the current CA certificate (admin session or agent token with
# scope device_pki:ca:read)
curl https://<your-clavex-domain>/api/v1/organizations/${orgId}/devices/ca \\
  -H "Authorization: Bearer <token>" | jq -r .ca_certificate_pem \\
  > /etc/mqtt-gateway/clavex_device_ca.pem

# Point your MQTT broker / gateway's mTLS trust store at this file`}
                  </pre>
                </div>
              </Card>

              {/* Enroll device */}
              <Card style={card}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 12 }}>
                  <h3 style={{ fontSize: 14, fontWeight: 700, margin: 0 }}>Enroll Device</h3>
                  <Button  variant="secondary" style={btn('ghost')} onClick={() => setShowEnrollForm(v => !v)}>
                    <RefreshCw size={13} /> {showEnrollForm ? 'Hide' : 'Enroll Device'}
                  </Button>
                </div>

                {showEnrollForm && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                    <div>
                      <span style={label}>Device ID</span>
                      <Input style={inp} placeholder="kimera-sensor-0042"
                        value={enrollForm.device_id}
                        onChange={e => setEnrollForm(f => ({ ...f, device_id: e.target.value }))} />
                    </div>
                    <div>
                      <span style={label}>Fleet ID (optional)</span>
                      <Input style={inp} placeholder="kimera-warehouse-fleet"
                        value={enrollForm.fleet_id}
                        onChange={e => setEnrollForm(f => ({ ...f, fleet_id: e.target.value }))} />
                    </div>
                    <Button variant="primary" style={{ ...btn('primary'), alignSelf: 'flex-start' }}
                      onClick={() => enrollSecretMut.mutate(enrollForm)}
                      disabled={!enrollForm.device_id || enrollSecretMut.isPending}>
                      {enrollSecretMut.isPending ? 'Creating…' : 'Create Bootstrap Secret'}
                    </Button>

                    {enrollResult && (
                      <div style={{ background: "var(--ui-success-surface)", border: "1px solid var(--ui-success-text)", borderRadius: 8, padding: '12px 16px' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }}>
                          <span style={{ fontSize: 13, fontWeight: 700, color: "var(--ui-success-text)" }}>Bootstrap Secret Created</span>
                          <Button variant="secondary" style={btn('ghost')} onClick={() => { navigator.clipboard.writeText(enrollResult.bootstrap_secret); toast.success('Secret copied') }}>
                            <ClipboardCopy size={13} /> Copy
                          </Button>
                        </div>
                        <pre style={{ fontFamily: 'monospace', fontSize: 10, margin: 0, overflowX: 'auto',
                          whiteSpace: 'pre-wrap', color: 'var(--clavex-text)' }}>
                          {enrollResult.bootstrap_secret}
                        </pre>
                        <p style={{ fontSize: 11, color: 'var(--ui-muted)', marginTop: 8 }}>
                          Device: <strong>{enrollResult.device_id}</strong> •
                          Expires: <strong>{new Date(enrollResult.expires_at).toLocaleString()}</strong>
                        </p>
                        <details style={{ marginTop: 8 }}>
                          <summary style={{ fontSize: 12, cursor: 'pointer', color: 'var(--ui-muted)' }}>
                            Usage instructions
                          </summary>
                          <pre style={{ fontSize: 11, fontFamily: 'monospace', margin: '8px 0 0',
                            whiteSpace: 'pre-wrap', color: 'var(--ui-muted)' }}>
{`# On the device, once, with a PKCS#10 CSR generated locally:
curl -X POST https://<your-clavex-domain>/api/v1/organizations/${orgId}/devices/enroll \\
  -H "Content-Type: application/json" \\
  -d '{"device_id":"${enrollResult.device_id}","bootstrap_secret":"<secret above>","csr_pem":"<CSR PEM>"}'

# Response contains certificate_pem + issuing_ca_pem — install both and
# configure the device to renew via the mTLS renewal endpoint before expiry.`}
                          </pre>
                        </details>
                      </div>
                    )}
                  </div>
                )}
              </Card>
            </>
          )}
        </div>
      )}
    </div>
  )
}
