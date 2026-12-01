import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { Button, Card, Input, Modal, Select, Spinner } from '@/components/ui'
import { ProviderDirectory } from '@/components/IdentityProvidersPage'
import { getOptionalConfig, nationalConfigKey, orgPath, useDirectoryProviders } from '@/lib/federationProviders'
import api from '@/lib/api'

export function NationalBroker({ orgId, scheme }: { orgId: string; scheme: 'cie' | 'bundid' }) {
  const directory = useDirectoryProviders(orgId)
  const queries = useQueryClient()
  const [adding, setAdding] = useState(false)
  const [environment, setEnvironment] = useState('production')
  const providers = directory.data?.filter(idp => idp.provider_type === scheme) ?? []
  const save = useMutation({
    mutationFn: (body: object) => api.post(orgPath(orgId) + '/' + scheme, body),
    onSuccess: () => {
      void queries.invalidateQueries({ queryKey: ['idps', orgId] })
      setAdding(false)
      toast.success('Registration saved')
    },
    onError: () => toast.error('Could not save registration'),
  })

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    save.mutate({
      name: data.get('name'), client_id: data.get('client_id'), client_secret: data.get('client_secret'),
      environment, is_active: data.has('is_active'), allow_jit: data.has('allow_jit'),
      ...(scheme === 'bundid' && { assurance_level: data.get('assurance_level') }),
    })
  }

  return (
    <div className="space-y-4">
      {directory.isPending && <Spinner />}
      {directory.isError && <p role="alert">Broker registrations could not be loaded.</p>}
      {directory.isSuccess && <>
        <div className="flex items-center justify-between gap-3">
          <h2 className="text-sm font-semibold">OIDC broker registrations</h2>
          <Button onClick={() => { setEnvironment('production'); setAdding(true) }}>Add registration</Button>
        </div>
        {providers.length === 0 && <Card className="p-4 text-sm text-gray-600">No OIDC broker registrations.</Card>}
        <ProviderDirectory orgId={orgId} providers={providers} />
      </>}
      {adding && <Modal open title={scheme === 'cie' ? 'Register CIE' : 'Register BundID broker'} onClose={() => setAdding(false)}>
        <form onSubmit={submit} className="space-y-4">
          <Input label="Display name" name="name" required maxLength={128} />
          <Input label="Client ID" name="client_id" required />
          <Input label="Client secret" name="client_secret" type="password" required autoComplete="new-password" />
          <Select label="Environment" value={environment} onChange={event => setEnvironment(event.target.value)}>
            <option value="production">Production</option>
            {scheme === 'cie' ? <option value="preproduction">Preproduction</option> : <option value="integration">Integration</option>}
          </Select>
          {scheme === 'bundid' && <Input name="assurance_level" label="Requested assurance URI" placeholder="Optional" />}
          <label className="flex gap-2 text-sm"><input type="checkbox" name="is_active" /> Enable for this organization</label>
          <label className="flex gap-2 text-sm"><input type="checkbox" name="allow_jit" /> Allow just-in-time user provisioning</label>
          <div className="flex gap-2">
            <Button type="submit" disabled={save.isPending}>Save registration</Button>
            <Button type="button" variant="secondary" onClick={() => setAdding(false)}>Cancel</Button>
          </div>
        </form>
      </Modal>}
    </div>
  )
}

interface BundIDSAMLConfig {
  entity_id: string
  org_name: string
  org_display_name: string
  org_url: string
  contact_email: string
  contact_phone?: string
  environment: string
  min_loa: string
  attribute_set: string[]
  is_active: boolean
}

const bundFields = [
  { name: 'entity_id', label: 'SP EntityID', type: 'url' },
  { name: 'org_name', label: 'Registered organization name' },
  { name: 'org_display_name', label: 'Organization display name' },
  { name: 'org_url', label: 'Organization website', type: 'url' },
  { name: 'contact_email', label: 'Contact email', type: 'email' },
  { name: 'contact_phone', label: 'Contact phone', type: 'tel', optional: true },
] as const

export function BundIDSAML({ orgId }: { orgId: string }) {
  const endpoint = orgPath(orgId) + '/bundid-saml'
  const key = nationalConfigKey(orgId, 'bundid')
  const queries = useQueryClient()
  const config = useQuery({
    queryKey: key,
    queryFn: () => getOptionalConfig<BundIDSAMLConfig>(endpoint + '/config'),
    retry: false,
  })
  const save = useMutation({
    mutationFn: (body: object) => api.put(endpoint + '/config', body),
    onSuccess: ({ data }) => {
      queries.setQueryData(key, data)
      toast.success('BundID SAML configuration saved')
    },
    onError: () => toast.error('Could not save BundID SAML configuration'),
  })

  async function downloadMetadata() {
    try {
      const { data } = await api.get(endpoint + '/metadata', { responseType: 'blob' })
      const url = URL.createObjectURL(data)
      const link = document.createElement('a')
      link.href = url
      link.download = 'bundid-sp-metadata.xml'
      link.click()
      URL.revokeObjectURL(url)
    } catch {
      toast.error('Metadata download failed')
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    save.mutate({
      ...Object.fromEntries(data),
      attribute_set: String(data.get('attribute_set')).split('\n').map(line => line.trim()).filter(Boolean),
      is_active: data.has('is_active'),
    })
  }

  if (config.isPending) return <Spinner />
  if (config.isError) return <p role="alert">BundID SAML configuration could not be loaded.</p>
  const current = config.data
  return (
    <Card className="p-5">
      <form className="space-y-4" onSubmit={submit}>
        <div className="grid gap-4 md:grid-cols-2">
          {bundFields.map(field => <Input key={field.name} label={field.label} type={'type' in field ? field.type : 'text'}
            name={field.name} required={!('optional' in field)} defaultValue={current?.[field.name]} />)}
          <Select label="Environment" name="environment" defaultValue={current?.environment ?? 'integration'}>
            <option value="integration">Integration</option><option value="production">Production</option>
          </Select>
          <Select label="Minimum authentication assurance" name="min_loa" defaultValue={current?.min_loa ?? 'substantial'}>
            <option value="low">Low</option><option value="substantial">Substantial</option><option value="high">High</option>
          </Select>
        </div>
        <label className="block text-sm">Requested attribute URIs, one per line
          <textarea className="mt-1 w-full rounded-md border border-gray-300 p-2" name="attribute_set" rows={4}
            placeholder="Leave blank for the scheme’s base attribute set" defaultValue={current?.attribute_set.join('\n')} />
        </label>
        <label className="flex gap-2 text-sm"><input name="is_active" type="checkbox" defaultChecked={current?.is_active} /> Enable for this organization</label>
        <div className="flex flex-wrap gap-2">
          <Button type="submit" disabled={save.isPending}>Save configuration</Button>
          {current && <Button type="button" variant="secondary" onClick={() => void downloadMetadata()}>Download SP metadata</Button>}
        </div>
      </form>
    </Card>
  )
}
