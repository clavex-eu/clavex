/** Local development catalog; not a new administration route or capability. */
import { useState } from 'react'
import { createRoot } from 'react-dom/client'
import { Button, Input, Select, Textarea, Checkbox, Radio, Switch, Card, Modal, PageHeader, EmptyState, AlertBanner, Badge, ConfigurationSection, Pagination, TabGroup, TabList, Tab, TabPanels, TabPanel, ResourceIdentity } from './components/ui'
import './index.css'
function Catalog() {
 const [open,setOpen]=useState(false),[page,setPage]=useState(1)
 return <main className="max-w-6xl mx-auto p-8 space-y-6"><PageHeader title="Clavex component catalog" subtitle="Local development reference. Synthetic values only." action={<Button onClick={()=>setOpen(true)}>Open dialog</Button>}/>
 <Card className="p-6 space-y-4"><h2>Actions and status</h2><div className="ui-form-actions">{(['primary','secondary','danger','ghost'] as const).map(variant=><Button key={variant} variant={variant}>{variant}</Button>)}<Button disabled>Disabled</Button><Button loading>Working</Button></div><div className="ui-form-actions">{(['green','gray','red','yellow','blue','purple'] as const).map(variant=><Badge key={variant} variant={variant}>{variant}</Badge>)}</div></Card>
 <ConfigurationSection title="Configuration" description="White surfaces, explicit labels and validation."><Input label="Name" placeholder="Example name"/><Input label="Invalid field" error="Enter a value."/><Textarea label="Description" hint="Explain the setting."/><Select label="Mode"><option>Managed</option><option>Inherited</option></Select><div className="ui-form-actions"><label><Checkbox/> Enabled</label><label><Radio name="catalog-choice"/> Selected option</label><label><Switch/> Notifications</label></div><Input label="Read only" value="Inherited setting" readOnly/><Input label="Disabled" disabled value="Unavailable"/></ConfigurationSection>
 <TabGroup><TabList className="ui-tabs"><Tab>Overview</Tab><Tab>Configuration</Tab></TabList><TabPanels><TabPanel><Card><EmptyState title="No resources" message="Create a resource using the page action."/></Card></TabPanel><TabPanel><AlertBanner>Configuration uses the same shared controls.</AlertBanner></TabPanel></TabPanels></TabGroup>
 <Card className="p-6 space-y-4"><PageHeader title="Long-description header" subtitle="A deliberately long description preserves readable context without shrinking either of the primary or supporting workflow actions on desktop. Narrow screens place the actions below this description."
 action={<><Button>Save changes</Button><Button variant="secondary">View audit history</Button></>}/>
 <ResourceIdentity name="Long synthetic resource name for shared ownership presentation" managedBy="k8s-operator" managedRef="cluster.example.invalid/namespace/resource"/>
 <ResourceIdentity name="SyntheticOpaqueResourceIdentifierWithoutSpacesForWrappingVerification" managedBy="provider-with-a-very-long-opaque-identifier.example.invalid"/>
 </Card>
 <Card className="p-6 space-y-3"><h2>Semantic alerts</h2>{(['info','warning','danger','success'] as const).map(variant=><AlertBanner key={variant} variant={variant} title={`${variant} example`}>Synthetic description and metadata remain readable.</AlertBanner>)}</Card>
 <Pagination page={page} pages={3} onChange={setPage}/><Modal open={open} onClose={()=>setOpen(false)} title="Create example" description="Focus remains inside this dialog."><form onSubmit={e=>{e.preventDefault();setOpen(false)}} className="space-y-4"><Input label="Required name" required autoFocus/><div className="ui-form-actions"><Button type="button" variant="secondary" onClick={()=>setOpen(false)}>Cancel</Button><Button type="submit">Create example</Button></div></form></Modal></main>
}
createRoot(document.getElementById('root')!).render(<Catalog/> )
