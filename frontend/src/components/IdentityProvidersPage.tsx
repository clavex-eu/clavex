import { confirmAction } from '@/components/ui/ConfirmationHost'
import { EnterpriseSAMLProvider, enterpriseSAMLRoot, type EnterpriseSAMLItem } from '@/components/EnterpriseSAMLProvider'
import NationalIdentity from '@/components/NationalIdentity'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, Pencil, Trash2, Globe, X } from 'lucide-react'
import toast from 'react-hot-toast'
import { Link, useParams } from 'react-router'
import { type DirectoryProvider as IDP, isNationalBroker, schemes, useNationalInventory, brokerEnvironment } from '@/lib/federationProviders'
import api from '@/lib/api'
import { destinationError } from '@/lib/errors'
import { Button, Card, PageHeader, Spinner, Modal, ResourceIdentity , Input, Textarea , TableContainer } from '@/components/ui'

// ── Types ──────────────────────────────────────────────────────────────────────

interface IDPForm {
  name: string
  provider_type: string
  client_id: string
  client_secret: string
  authorization_url: string
  token_url: string
  userinfo_url: string
  scopes: string
  email_claim: string
  first_name_claim: string
  last_name_claim: string
  is_active: boolean
  allow_jit: boolean
  roles_claim: string
  role_claim_mappings: Record<string, string>
  // Apple Sign In With Apple credentials
  apple_team_id: string
  apple_key_id: string
  apple_private_key: string
}

interface Props {
  orgId: string
}

// ── Provider icons ─────────────────────────────────────────────────────────────

function ProviderIcon({ type, className = 'h-4 w-4' }: { type: string; className?: string }) {
  switch (type) {
    case 'google':
      return (
        <svg className={className} viewBox="0 0 24 24" aria-hidden="true">
          <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"/>
          <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/>
          <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l3.66-2.84z"/>
          <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"/>
        </svg>
      )
    case 'github':
      return (
        <svg className={className} viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
          <path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0 0 24 12c0-6.63-5.37-12-12-12z"/>
        </svg>
      )
    case 'gitlab':
      return (
        <svg className={className} viewBox="0 0 24 24" aria-hidden="true">
          <path fill="#E24329" d="M23.955 13.587l-1.342-4.135-2.664-8.189a.455.455 0 00-.867 0L16.418 9.45H7.582L4.918 1.263a.455.455 0 00-.867 0L1.387 9.45.045 13.587a.924.924 0 00.331 1.023L12 23.054l11.624-8.444a.923.923 0 00.331-1.023"/>
        </svg>
      )
    case 'microsoft':
      return (
        <svg className={className} viewBox="0 0 24 24" aria-hidden="true">
          <path fill="#F25022" d="M1 1h10v10H1z"/>
          <path fill="#00A4EF" d="M13 1h10v10H13z"/>
          <path fill="#7FBA00" d="M1 13h10v10H1z"/>
          <path fill="#FFB900" d="M13 13h10v10H13z"/>
        </svg>
      )
    case 'apple':
      return (
        <svg className={className} viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
          <path d="M17.05 20.28c-.98.95-2.05.8-3.08.35-1.09-.46-2.09-.48-3.24 0-1.44.62-2.2.44-3.06-.35C2.79 15.25 3.51 7.7 9.05 7.4c1.36.07 2.29.74 3.08.8 1.18-.24 2.31-.93 3.57-.84 1.51.12 2.65.72 3.4 1.8-3.12 1.87-2.38 5.98.48 7.13-.57 1.5-1.31 2.99-2.54 3.99zM12.03 7.25c-.15-2.23 1.66-4.07 3.74-4.25.29 2.58-2.34 4.5-3.74 4.25z"/>
        </svg>
      )
    case 'linkedin':
      return (
        <svg className={className} viewBox="0 0 24 24" fill="#0A66C2" aria-hidden="true">
          <path d="M20.447 20.452h-3.554v-5.569c0-1.328-.027-3.037-1.852-3.037-1.853 0-2.136 1.445-2.136 2.939v5.667H9.351V9h3.414v1.561h.046c.477-.9 1.637-1.85 3.37-1.85 3.601 0 4.267 2.37 4.267 5.455v6.286zM5.337 7.433a2.062 2.062 0 0 1-2.063-2.065 2.064 2.064 0 1 1 2.063 2.065zm1.782 13.019H3.555V9h3.564v11.452zM22.225 0H1.771C.792 0 0 .774 0 1.729v20.542C0 23.227.792 24 1.771 24h20.451C23.2 24 24 23.227 24 22.271V1.729C24 .774 23.2 0 22.222 0h.003z"/>
        </svg>
      )
    default:
      return <Globe className={className} />
  }
}

const PROVIDER_LABELS: Record<string, string> = {
  oidc: 'OIDC',
  google: 'Google',
  github: 'GitHub',
  microsoft: 'Microsoft',
  gitlab: 'GitLab',
  apple: 'Apple',
  linkedin: 'LinkedIn',
}

// ── Presets for known providers ────────────────────────────────────────────────

const PRESETS: Record<string, Partial<IDPForm>> = {
  oidc: {},
  google: {
    authorization_url: 'https://accounts.google.com/o/oauth2/v2/auth',
    token_url:         'https://oauth2.googleapis.com/token',
    userinfo_url:      'https://openidconnect.googleapis.com/v1/userinfo',
    scopes:            'openid email profile',
    email_claim:       'email',
    first_name_claim:  'given_name',
    last_name_claim:   'family_name',
  },
  github: {
    authorization_url: 'https://github.com/login/oauth/authorize',
    token_url:         'https://github.com/login/oauth/access_token',
    userinfo_url:      'https://api.github.com/user',
    scopes:            'read:user user:email',
    email_claim:       'email',
    first_name_claim:  'name',
    last_name_claim:   '',
  },
  microsoft: {
    authorization_url: 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
    token_url:         'https://login.microsoftonline.com/common/oauth2/v2.0/token',
    userinfo_url:      'https://graph.microsoft.com/oidc/userinfo',
    scopes:            'openid email profile',
    email_claim:       'email',
    first_name_claim:  'given_name',
    last_name_claim:   'family_name',
  },
  gitlab: {
    authorization_url: 'https://gitlab.com/oauth/authorize',
    token_url:         'https://gitlab.com/oauth/token',
    userinfo_url:      'https://gitlab.com/oauth/userinfo',
    scopes:            'openid email profile',
    email_claim:       'email',
    first_name_claim:  'given_name',
    last_name_claim:   'family_name',
  },
  apple: {
    authorization_url: 'https://appleid.apple.com/auth/authorize',
    token_url:         'https://appleid.apple.com/auth/token',
    userinfo_url:      'https://appleid.apple.com/auth/userinfo',
    scopes:            'name email',
    email_claim:       'email',
    first_name_claim:  'given_name',
    last_name_claim:   'family_name',
  },
  linkedin: {
    authorization_url: 'https://www.linkedin.com/oauth/v2/authorization',
    token_url:         'https://www.linkedin.com/oauth/v2/accessToken',
    userinfo_url:      'https://api.linkedin.com/v2/userinfo',
    scopes:            'openid profile email',
    email_claim:       'email',
    first_name_claim:  'given_name',
    last_name_claim:   'family_name',
  },
}

const BLANK_FORM: IDPForm = {
  name:              '',
  provider_type:     'oidc',
  client_id:         '',
  client_secret:     '',
  authorization_url: '',
  token_url:         '',
  userinfo_url:      '',
  scopes:            'openid email profile',
  email_claim:       'email',
  first_name_claim:  'given_name',
  last_name_claim:   'family_name',
  is_active:         true,
  allow_jit:         true,
  roles_claim:       '',
  role_claim_mappings: {},
  apple_team_id:     '',
  apple_key_id:      '',
  apple_private_key: '',
}

// ── Form modal ─────────────────────────────────────────────────────────────────

function IDPFormModal({
  orgId,
  editing,
  initialType,
  onClose,
}: {
  orgId: string
  editing: IDP | null
  initialType: string
  onClose: () => void
}) {
  const qc = useQueryClient()
  const [form, setForm] = useState<IDPForm>(
    editing
      ? {
          name:              editing.name,
          provider_type:     editing.provider_type,
          client_id:         editing.client_id,
          client_secret:     '',
          authorization_url: editing.authorization_url,
          token_url:         editing.token_url,
          userinfo_url:      editing.userinfo_url ?? '',
          scopes:            editing.scopes,
          email_claim:       editing.email_claim,
          first_name_claim:  editing.first_name_claim,
          last_name_claim:   editing.last_name_claim,
          is_active:         editing.is_active,
          allow_jit:         editing.allow_jit,
          roles_claim:       editing.roles_claim ?? '',
          role_claim_mappings: editing.role_claim_mappings ?? {},
          apple_team_id:     editing.apple_team_id ?? '',
          apple_key_id:      editing.apple_key_id ?? '',
          apple_private_key: '',
        }
      : { ...BLANK_FORM, ...PRESETS[initialType], provider_type: initialType },
  )

  const set = <K extends keyof IDPForm>(key: K, val: IDPForm[K]) =>
    setForm((prev) => ({ ...prev, [key]: val }))

  const save = useMutation({
    mutationFn: (body: IDPForm) =>
      editing
        ? api.patch(`/organizations/${orgId}/identity-providers/${editing.id}`, body)
        : api.post(`/organizations/${orgId}/identity-providers`, body),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['idps', orgId] })
      toast.success(editing ? 'Provider updated' : 'Provider created')
      onClose()
    },
    onError: (error) => toast.error(destinationError(error, 'provider credential', 'Failed to save identity provider'), { duration: 12000 }),
  })

  const textField = (
    label: string,
    field: keyof IDPForm,
    opts?: { type?: string; placeholder?: string; required?: boolean },
  ) => (
    <div>

      <Input label={<>{label}</>}
        type={opts?.type ?? 'text'}
        required={opts?.required}
        placeholder={opts?.placeholder}
        value={String(form[field])}
        onChange={(e) => set(field, e.target.value as IDPForm[typeof field])}
        className="w-full rounded-lg border border-gray-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-[var(--ui-action)]"
      />
    </div>
  )

  const isApple = form.provider_type === 'apple'

  return (
    <Modal
      open
      title={editing ? 'Edit Identity Provider' : 'Add Identity Provider'}
      onClose={onClose}
      size="lg"
    >
      <div className="space-y-4">
        <p className="flex items-center gap-2 text-sm font-medium text-gray-700">
          <ProviderIcon type={form.provider_type} /> {PROVIDER_LABELS[form.provider_type] ?? form.provider_type.toUpperCase()}
        </p>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          {textField('Display name', 'name', { required: true, placeholder: 'e.g. Company SSO' })}
          {textField('Client ID', 'client_id', { required: true })}
          {!isApple && textField(editing ? 'Client secret (leave blank to keep)' : 'Client secret', 'client_secret', {
            type: 'password',
            required: !editing,
          })}
          {textField('Scopes', 'scopes')}
        </div>

        {/* Apple-specific JWT credentials */}
        {isApple && (
          <div className="rounded-xl border border-amber-200 bg-amber-50/60 p-4 space-y-3">
            <div>
              <p className="text-xs font-semibold text-amber-800 uppercase tracking-wide">Sign in with Apple credentials</p>
              <p className="text-xs text-amber-700 mt-0.5">
                Clavex generates the ES256 JWT client secret automatically. Provide your Team ID, Key ID, and the .p8 private key from Apple Developer portal.
              </p>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {textField('Team ID', 'apple_team_id', { required: true, placeholder: 'XXXXXXXXXX' })}
              {textField('Key ID', 'apple_key_id', { required: true, placeholder: 'XXXXXXXXXX' })}
            </div>
            <div>

              <Textarea label={<>{editing ? 'Private key (.p8 content — leave blank to keep)' : 'Private key (.p8 content)'}</>}
                rows={5}
                placeholder={'-----BEGIN PRIVATE KEY-----\n…\n-----END PRIVATE KEY-----'}
                value={form.apple_private_key}
                onChange={(e) => set('apple_private_key', e.target.value)}
                className="w-full rounded-lg border border-gray-300 px-3 py-2 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-[var(--ui-action)]"
              />
            </div>
          </div>
        )}

        <div className="space-y-3">
          {textField('Authorization URL', 'authorization_url', { required: true, placeholder: 'https://…/authorize' })}
          {textField('Token URL', 'token_url', { required: true, placeholder: 'https://…/token' })}
          {textField('UserInfo URL', 'userinfo_url', { placeholder: 'https://…/userinfo' })}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          {textField('Email claim', 'email_claim')}
          {textField('First name claim', 'first_name_claim')}
          {textField('Last name claim', 'last_name_claim')}
        </div>

        <label className="flex items-center gap-3 cursor-pointer select-none">
          <Input
            type="checkbox"
            checked={form.is_active}
            onChange={(e) => set('is_active', e.target.checked)}
            className="h-4 w-4 rounded border-gray-300 text-[var(--ui-action)]"
          />
          <span className="text-sm text-gray-700">Active (show on login page)</span>
        </label>

        {/* JIT provisioning */}
        <div className="border border-gray-100 rounded-xl p-4 space-y-4 bg-gray-50/60">
          <div className="flex items-start justify-between gap-4">
            <div>
              <p className="text-sm font-medium text-gray-800">JIT provisioning</p>
              <p className="text-xs text-gray-500 mt-0.5">
                Automatically create user accounts on first login via this provider.
              </p>
            </div>
            <Button variant="secondary"
              type="button"
              onClick={() => set('allow_jit', !form.allow_jit)}
              className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors
                ${form.allow_jit ? 'bg-[var(--ui-action)]' : 'bg-gray-300'}`}
            >
              <span
                className={`pointer-events-none inline-block h-4 w-4 rounded-full bg-white shadow ring-0 transition-transform
                  ${form.allow_jit ? 'translate-x-4' : 'translate-x-0'}`}
              />
            </Button>
          </div>

          {/* Role claim mappings */}
          <div>

            <Input label={<>Roles / groups claim name
            </>}
              type="text"
              placeholder="e.g. groups, roles"
              value={form.roles_claim}
              onChange={(e) => set('roles_claim', e.target.value)}
              className="w-full rounded-lg border border-gray-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-[var(--ui-action)]"
            />
            <p className="mt-1 text-xs text-gray-400">
              Claim in the userinfo response that contains group/role values.
            </p>
          </div>

          {form.roles_claim.trim() !== '' && (
            <div>
              <div className="flex items-center justify-between mb-2">
                <label className="text-xs font-medium text-gray-600">Claim → role mappings</label>
                <Button variant="primary"
                  type="button"
                  onClick={() => set('role_claim_mappings', { ...form.role_claim_mappings, '': '' })}
                  className="text-xs text-[var(--ui-action)] hover:underline"
                >
                  + Add mapping
                </Button>
              </div>
              {Object.entries(form.role_claim_mappings).length === 0 ? (
                <p className="text-xs text-gray-400 italic">No mappings — add one above.</p>
              ) : (
                <div className="space-y-2">
                  {Object.entries(form.role_claim_mappings).map(([claimVal, localRole], idx) => (
                    <div key={idx} className="flex items-center gap-2">
                      <Input
                        type="text"
                        placeholder="Claim value (e.g. admins)"
                        value={claimVal}
                        onChange={(e) => {
                          const entries = Object.entries(form.role_claim_mappings)
                          entries[idx][0] = e.target.value
                          set('role_claim_mappings', Object.fromEntries(entries))
                        }}
                        className="flex-1 rounded-lg border border-gray-300 px-2.5 py-1.5 text-xs focus:outline-none focus:ring-2 focus:ring-[var(--ui-action)]"
                      />
                      <span className="text-gray-400 text-xs">→</span>
                      <Input
                        type="text"
                        placeholder="Local role name"
                        value={localRole}
                        onChange={(e) => {
                          const entries = Object.entries(form.role_claim_mappings)
                          entries[idx][1] = e.target.value
                          set('role_claim_mappings', Object.fromEntries(entries))
                        }}
                        className="flex-1 rounded-lg border border-gray-300 px-2.5 py-1.5 text-xs focus:outline-none focus:ring-2 focus:ring-[var(--ui-action)]"
                      />
                      <Button aria-label="Remove item" variant="secondary"
                        type="button"
                        onClick={() => {
                          const entries = Object.entries(form.role_claim_mappings)
                          entries.splice(idx, 1)
                          set('role_claim_mappings', Object.fromEntries(entries))
                        }}
                        className="p-1 rounded hover:bg-red-50 text-gray-400 hover:text-red-500 transition-colors"
                      >
                        <X className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        <div className="flex justify-end gap-2 pt-2 border-t border-gray-100">
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={() => save.mutate(form)} disabled={save.isPending}>
            {save.isPending ? 'Saving…' : editing ? 'Update' : 'Create'}
          </Button>
        </div>
      </div>
    </Modal>
  )
}

// ── Main export ────────────────────────────────────────────────────────────────

const categories = [
  { title: 'Enterprise', types: ['oidc', 'microsoft', 'gitlab'] },
  { title: 'Social', types: ['google', 'github', 'apple', 'linkedin'] },
]

export function ProviderDirectory({ orgId, providers, manageLifecycle = false }: { orgId: string; providers: IDP[]; manageLifecycle?: boolean }) {
  const qc = useQueryClient()
  const [lifecycle, setLifecycle] = useState<IDP | null>(null)
  const [section, setSection] = useState<'configuration' | 'identities' | 'audit'>('configuration')
  const [editing, setEditing] = useState<IDP | null>(null)
  const remove = useMutation({
    mutationFn: (id: string) => api.delete(`/organizations/${orgId}/identity-providers/${id}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['idps', orgId] })
      toast.success('Provider removed')
    },
    onError: () => toast.error('Failed to remove provider'),
  })

  return (
    <>
      {providers.length > 0 && <Card className="overflow-x-auto">
        <TableContainer label="Identity Providers Page table"><table className="w-full text-left text-sm">
          <thead className="bg-gray-50 text-gray-600">
            <tr>
              {['Provider', 'Protocol', 'Ownership / environment', 'Status', ''].map(title => <th key={title} className="px-4 py-3">{title}</th>)}
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-100">
            {providers.map(idp => {
              const category = categories.find(group => group.types.includes(idp.provider_type))?.title
              return <tr key={idp.id}>
                <td className="px-4 py-3">
                  <div className="flex items-start gap-2"><ProviderIcon type={idp.provider_type} /><ResourceIdentity name={idp.name} managedBy={idp.managed_by} managedRef={idp.managed_ref}/></div>
                  <span className="text-xs text-gray-600">{category ?? (isNationalBroker(idp) ? 'National identity' : 'Federated login')}{idp.allow_jit && ' · JIT provisioning'}</span>
                </td>
                <td className="px-4 py-3">{idp.provider_type === 'github' ? 'OAuth 2.0' : ['oidc', 'google', 'microsoft', 'gitlab', 'apple', 'linkedin', 'cie', 'bundid'].includes(idp.provider_type) ? 'OIDC' : 'OAuth / OIDC'}</td>
                <td className="px-4 py-3">Organization{brokerEnvironment(idp) && ` · ${brokerEnvironment(idp)}`}</td>
                <td className="px-4 py-3"><span className={idp.is_active ? 'text-emerald-700' : 'text-gray-600'}>{idp.is_active ? 'Enabled' : 'Disabled'}</span></td>
                <td className="px-4 py-3">
                  <div className="flex justify-end gap-3">
                    {manageLifecycle && idp.lifecycle_supported &&
                      <Button variant="secondary" className="font-medium text-emerald-800 underline" type="button" onClick={() => {
                        setSection('configuration')
                        setLifecycle(idp)
                      }}>Identity lifecycle</Button>}
                    <Button variant="secondary" type="button" onClick={() => setEditing(idp)} aria-label={`Edit ${idp.name}`}><Pencil className="h-4 w-4" /></Button>
                    <Button variant="danger" type="button" onClick={async () => {
                      if ((await confirmAction(`Remove "${idp.name}"?`))) remove.mutate(idp.id)
                    }} aria-label={`Delete ${idp.name}`}><Trash2 className="h-4 w-4" /></Button>
                  </div>
                </td>
              </tr>
            })}
          </tbody>
        </table></TableContainer>
      </Card>}
      {lifecycle && <Modal open size="xl" title={lifecycle.name + ' identity lifecycle'} onClose={() => setLifecycle(null)}>
        <div className="mb-4 flex gap-2" aria-label="Identity lifecycle sections">
          {([['configuration', 'Policy'], ['identities', 'External identities'], ['audit', 'Audit']] as const).map(([id, label]) =>
            <Button key={id} variant={id === section ? 'primary' : 'secondary'} aria-pressed={id === section} onClick={() => setSection(id)}>{label}</Button>)}
        </div>
        <NationalIdentity key={lifecycle.id} orgId={orgId} scheme="enterprise" providerName={lifecycle.name} providerType={lifecycle.provider_type} registrationId={lifecycle.id} section={section} />
      </Modal>}
      {editing && <IDPFormModal key={editing.id} orgId={orgId} editing={editing} initialType={editing.provider_type} onClose={() => setEditing(null)} />}
    </>
  )
}

export default function IdentityProvidersPage({ orgId }: Props) {
  const { orgSlug } = useParams()
  const euroId = `/admin/${orgSlug}/euroid`
  const inventory = useNationalInventory(orgId)
  const generic = (inventory.directory.data ?? []).filter(idp => !isNationalBroker(idp))
  const [saml, setSaml] = useState<string | 'new'>()
  const samlDirectory = useQuery({ queryKey: [enterpriseSAMLRoot(orgId)], queryFn: async () =>
    (await api.get<EnterpriseSAMLItem[]>(enterpriseSAMLRoot(orgId))).data ?? [] })

  const [adding, setAdding] = useState(false)
  const [type, setType] = useState<string>()

  return (
    <div className="space-y-5">
      <PageHeader title="Identity Providers" subtitle="Enterprise, social and national federation for this organization"
        action={<Button onClick={() => setAdding(true)}><Plus className="h-4 w-4" />Add provider</Button>} />
      {inventory.failed.length > 0 && <p role="status" className="text-sm text-amber-800">Configuration unavailable for {inventory.failed.join(', ')}.</p>}
      {inventory.loading && <Spinner />}
      {!inventory.loading && !inventory.failed.length && generic.length === 0 && inventory.rows.length === 0 && samlDirectory.isSuccess && samlDirectory.data.length === 0 &&
        <Card className="p-6 text-sm text-gray-600">This organization has no configured identity providers.</Card>}
      <ProviderDirectory orgId={orgId} providers={generic} manageLifecycle />
      {samlDirectory.isError && <p role="alert">Enterprise SAML configuration could not be loaded.</p>}
      {samlDirectory.data && samlDirectory.data.length > 0 && <Card className="divide-y divide-gray-100">
        {samlDirectory.data.map(item => <Button variant="secondary" key={item.id} className="flex w-full items-center justify-between gap-2 p-4 text-left text-sm hover:bg-gray-50"
          onClick={() => setSaml(item.id)}><strong>{item.name}</strong><span>Enterprise · SAML 2.0 · {item.enabled ? 'Enabled' : 'Disabled'}</span></Button>)}
      </Card>}
      {saml && <Modal open size="xl" title="Enterprise SAML 2.0" onClose={() => setSaml(undefined)}>
        <EnterpriseSAMLProvider orgId={orgId} providerId={saml === 'new' ? undefined : saml} onSaved={setSaml} />
      </Modal>}

      {inventory.rows.length > 0 && <Card className="divide-y divide-gray-100">
        <h2 className="px-4 py-3 text-sm font-semibold">National and European identity</h2>
        {inventory.rows.map(row => <Link key={row.id} to={`${euroId}/${row.scheme}/${row.tab}`}
          className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-sm hover:bg-gray-50">
          <span className="font-medium">{row.name}</span>
          <span className="text-gray-600">{[row.protocol, row.ownership, row.environment, row.status].filter(Boolean).join(' · ')}</span>
        </Link>)}
      </Card>}
      {adding && <Modal open title="Add Identity Provider" onClose={() => setAdding(false)}>
        <div className="space-y-5">
          {categories.map(category => <section key={category.title}>
            <h3 className="mb-2 text-sm font-semibold">{category.title}</h3>
            <div className="flex flex-wrap gap-2">{category.types.map(value =>
              <Button key={value} variant="secondary" onClick={() => { setAdding(false); setType(value) }}>
                <ProviderIcon type={value} />{value === 'oidc' ? 'OpenID Connect' : PROVIDER_LABELS[value]}
              </Button>)}{category.title === 'Enterprise' && <Button variant="secondary" onClick={() => { setAdding(false); setSaml('new') }}>Generic SAML 2.0</Button>}</div>
          </section>)}
          <section>
            <h3 className="mb-2 text-sm font-semibold">National and European identity</h3>
            <div className="flex flex-wrap gap-2">{schemes.map(scheme => <Link key={scheme.id} to={`${euroId}/${scheme.id}`}
              className="rounded-lg border border-gray-200 px-3 py-2 text-sm font-medium hover:bg-gray-50" onClick={() => setAdding(false)}>{scheme.name}</Link>)}</div>
          </section>
          <Button variant="secondary" onClick={() => setAdding(false)}>Cancel</Button>
        </div>
      </Modal>}
      {type && <IDPFormModal key={type} orgId={orgId} editing={null} initialType={type} onClose={() => setType(undefined)} />}
    </div>
  )
}
