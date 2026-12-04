import React, { useId } from 'react'
import { Dialog, DialogPanel, DialogTitle, Description } from '@headlessui/react'
import { cn } from '@/lib/cn'

// ── Badge ─────────────────────────────────────────────────────────────────────
interface BadgeProps { variant?: 'green' | 'gray' | 'red' | 'yellow' | 'blue' | 'purple'; children: React.ReactNode; className?: string }
const badgeVariants = {
  green:  'bg-[var(--ui-success-surface)] text-[var(--ui-success-text)]',
  gray:   'bg-[var(--ui-surface-muted)] text-[var(--ui-muted)]',
  red:    'bg-[var(--ui-danger-surface)] text-[var(--ui-danger-text)]',
  yellow: 'bg-[var(--ui-warning-surface)] text-[var(--ui-warning-text)]',
  blue:   'bg-[var(--ui-info-surface)] text-[var(--ui-info-text)]',
  purple: 'bg-[var(--ui-accent-surface)] text-[var(--ui-accent-text)]',
}
export function Badge({ variant = 'gray', children, className }: BadgeProps) {
  return (
    <span className={cn('inline-flex items-center rounded-full px-2.5 py-0.5 text-[10px] font-bold tracking-wide', badgeVariants[variant], className)}>
      {children}
    </span>
  )
}

// ── ManagedBadge ────────────────────────────────────────────────────────────────
// Shown next to a resource that is owned by an external declarative system
// (today: the Kubernetes operator, managed_by="k8s-operator"). Renders nothing
// when the resource is hand-managed. The native title tooltip warns that
// out-of-band edits here will be reverted at the next reconcile.
interface ManagedBadgeProps { managedBy?: string | null; managedRef?: string | null; className?: string }
export function ManagedBadge({ managedBy, managedRef, className }: ManagedBadgeProps) {
  if (!managedBy) return null
  const label = managedBy === 'k8s-operator'
    ? 'Managed by Kubernetes Operator'
    : `Managed by ${managedBy}`
  const via = managedRef ? ` via ${managedRef}` : ''
  const tooltip = `${label}${via}. This resource is managed declaratively. Changes made here will be reverted automatically. Edit the authoritative configuration instead.`
  return <span title={tooltip} className={cn('ui-managed-badge', className)}>
    <Badge variant="blue" className="whitespace-nowrap"><span aria-hidden="true">⚙ </span>{managedBy === 'k8s-operator' ? 'Kubernetes managed' : 'Managed'}</Badge>
    <span className="sr-only">{tooltip}</span>
  </span>
}

/** Name first; ownership and secondary metadata have their own wrapping row. */
export function ResourceIdentity({name, managedBy, managedRef, children}: {name:string; managedBy?:string|null; managedRef?:string|null; children?:React.ReactNode}) {
  return <div className="ui-resource-identity"><div className="ui-resource-name" title={name}>{name}</div>
    <div className="ui-resource-metadata"><ManagedBadge {...{managedBy,managedRef}}/>{children}</div></div>
}

// ── Button ────────────────────────────────────────────────────────────────────
interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost' | 'unstyled'
  size?: 'xs' | 'sm' | 'md'
  loading?: boolean
}
// Legacy per-page decoration cannot override semantic action/control variants.
function layoutStyle(style?: React.CSSProperties, control = false) {
  if (!style) return undefined
  const result = {...style}
  for (const key of ['background','backgroundColor','color','border','borderColor','borderWidth','borderRadius','boxShadow','fontFamily','fontWeight'] as const) delete result[key]
  if (control) for (const key of ['fontSize','padding','paddingTop','paddingBottom','paddingLeft','paddingRight'] as const) delete result[key]
  return result
}
const btnSizes = { xs: 'ui-button-xs', sm: 'ui-button-sm', md: 'ui-button-md' }
export function Button({ variant = 'primary', size = 'md', loading, className, children, style, ...props }: ButtonProps) {
  return <button {...props} aria-busy={loading || undefined} disabled={loading || props.disabled}
    style={variant === 'unstyled' ? style : layoutStyle(style, true)} data-variant={variant} className={cn(variant === 'unstyled' ? 'ui-button-unstyled' : `ui-button ui-button-${variant} ${btnSizes[size]}`, className)}>
    {loading && <Spinner size="xs" />}{children}
  </button>
}

// ── Input ─────────────────────────────────────────────────────────────────────
interface FieldProps { label?: React.ReactNode; error?: string; hint?: string }
interface InputProps extends React.InputHTMLAttributes<HTMLInputElement>, FieldProps { icon?: React.ReactNode; ref?: React.Ref<HTMLInputElement> }
function Field({ id, label, error, hint, children }: FieldProps & { id: string; children: React.ReactNode }) {
  if (!label && !error && !hint) return <>{children}</>
  return <div className="ui-field">
    {label && <label htmlFor={id} className="ui-label">{label}</label>}{children}
    {error && <p id={`${id}-error`} className="ui-field-error" role="alert">{error}</p>}
    {!error && hint && <p id={`${id}-hint`} className="ui-field-hint">{hint}</p>}
  </div>
}
export function Input({ label, error, hint, icon, className, id: suppliedId, style, ...props }: InputProps) {
  const generated = useId(); const id = suppliedId ?? generated
  const input = <input {...props} style={layoutStyle(style, true)} id={id} aria-invalid={error ? true : props['aria-invalid']}
    aria-describedby={props['aria-describedby'] ?? (error ? `${id}-error` : hint ? `${id}-hint` : undefined)}
    className={cn(props.type === 'checkbox' || props.type === 'radio' ? 'ui-choice' : 'input-base', icon && 'pl-9', className)} />
  return <Field {...{id, label, error, hint}}>{icon ? <div className="relative"><span aria-hidden="true" className="pointer-events-none absolute inset-y-0 left-0 flex items-center pl-3">{icon}</span>{input}</div> : input}</Field>
}
interface TextareaProps extends React.TextareaHTMLAttributes<HTMLTextAreaElement>, FieldProps {}
export function Textarea({ label, error, hint, className, id: suppliedId, style, ...props }: TextareaProps) {
  const generated = useId(); const id = suppliedId ?? generated
  return <Field {...{id, label, error, hint}}><textarea {...props} style={layoutStyle(style, true)} id={id} aria-invalid={error ? true : props['aria-invalid']} aria-describedby={props['aria-describedby'] ?? (error ? `${id}-error` : hint ? `${id}-hint` : undefined)} className={cn('input-base ui-textarea', className)} /></Field>
}
interface SelectProps extends React.SelectHTMLAttributes<HTMLSelectElement>, FieldProps {}
export function Select({ label, error, hint, className, children, id: suppliedId, style, ...props }: SelectProps) {
  const generated = useId(); const id = suppliedId ?? generated
  return <Field {...{id, label, error, hint}}><select {...props} style={layoutStyle(style, true)} id={id} aria-invalid={error ? true : props['aria-invalid']} aria-describedby={props['aria-describedby'] ?? (error ? `${id}-error` : hint ? `${id}-hint` : undefined)} className={cn('input-base ui-select', className)}>{children}</select></Field>
}
export function Checkbox(props: Omit<InputProps, 'type'>) { return <Input {...props} type="checkbox" /> }
export function Radio(props: Omit<InputProps, 'type'>) { return <Input {...props} type="radio" /> }
export function Switch(props: Omit<InputProps, 'type'>) { return <Input {...props} type="checkbox" role="switch" /> }

// ── Card ──────────────────────────────────────────────────────────────────────
export function Card({ children, className, style, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div {...props} style={layoutStyle(style)} className={cn('ui-card', className)}>{children}</div>
}
export function ConfigurationSection({ title, description, children, ...props }: React.HTMLAttributes<HTMLDivElement> & { title: string; description?: string }) {
  return <Card {...props} className={cn('ui-section', props.className)}><header><h2>{title}</h2>{description && <p className="ui-field-hint">{description}</p>}</header>{children}</Card>
}

// ── Spinner ───────────────────────────────────────────────────────────────────
export function Spinner({ size = 'md', className }: { size?: 'xs' | 'sm' | 'md' | 'lg'; className?: string }) {
  const sizes = { xs: 'h-3 w-3 border', sm: 'h-4 w-4 border-2', md: 'h-6 w-6 border-2', lg: 'h-8 w-8 border-2' }
  return (
    <div role="status" aria-label="Loading" className={cn('flex justify-center', size === 'md' || size === 'lg' ? 'py-10' : '')}>
      <div
        className={cn('animate-spin rounded-full', sizes[size], className)}
        style={{ borderColor: 'var(--clavex-200)', borderTopColor: 'var(--clavex-primary)' }}
      />
    </div>
  )
}

// ── Modal ─────────────────────────────────────────────────────────────────────
interface ModalProps { open: boolean; title: string; description?: string; onClose: () => void; children: React.ReactNode; size?: 'sm' | 'md' | 'lg' | 'xl' | '2xl' }
const modalSizes = { sm: 'max-w-sm', md: 'max-w-md', lg: 'max-w-lg', xl: 'max-w-xl', '2xl': 'max-w-2xl', wide: 'max-w-5xl' }
export function DialogSurface({open,title,onClose,children,size='md',placement='center'}:{open:boolean;title:React.ReactNode;onClose:()=>void;children:React.ReactNode;size?:keyof typeof modalSizes;placement?:'center'|'right'}) {
 return <Dialog open={open} onClose={onClose} className="fixed inset-0 z-50">
  <div className="ui-backdrop fixed inset-0" aria-hidden="true"/>
  <div className="fixed inset-0 overflow-y-auto"><div className={cn('flex min-h-full p-4',placement==='right'?'justify-end items-stretch':'items-center justify-center')}>
   <DialogPanel className={cn('ui-dialog ui-dialog-surface w-full',modalSizes[size])}><DialogTitle className="sr-only">{title}</DialogTitle>{children}</DialogPanel>
  </div></div>
 </Dialog>
}
export function Modal({ open, title, description, onClose, children, size = 'md' }: ModalProps) {
 return <DialogSurface {...{open,title,onClose,size}}><header className="ui-dialog-header"><h2>{title}</h2>
   {description && <Description className="ui-field-hint">{description}</Description>}
   <button type="button" className="ui-dialog-close ui-button ui-button-ghost" aria-label="Close dialog" onClick={onClose}>×</button>
  </header><div className="ui-dialog-body">{children}</div></DialogSurface>
}

// ── PageHeader ────────────────────────────────────────────────────────────────
export function ActionGroup({children,className}: {children:React.ReactNode;className?:string}) {
  return <div className={cn('ui-page-actions ui-action-group',className)}>{children}</div>
}
function HeaderLayout({children,action,icon,className}: {children:React.ReactNode;action?:React.ReactNode;icon?:React.ReactNode;className:string}) {
  return <div className={cn('ui-action-header',className)}>
    <div className="ui-page-heading">{icon && <span className="ui-header-icon" aria-hidden="true">{icon}</span>}
      <div className="ui-heading-copy">{children}</div></div>
    {action && <ActionGroup>{action}</ActionGroup>}
  </div>
}
export function PageHeader({ title, subtitle, action, icon }: { title: string; subtitle?: string; action?: React.ReactNode;icon?:React.ReactNode }) {
  return <HeaderLayout className="ui-page-header" {...{action,icon}}>
    <h1 style={{ fontSize: 20, fontWeight: 700, color: 'var(--clavex-ink)', letterSpacing: '-0.3px' }}>{title}</h1>
    {subtitle && <p style={{ fontSize: 13, color: 'var(--clavex-ink-subtle)', marginTop: 2 }}>{subtitle}</p>}
  </HeaderLayout>
}
export function SectionHeader({title,subtitle,action,level='h2',className}: {title:React.ReactNode;subtitle?:React.ReactNode;action?:React.ReactNode;level?:'h2'|'h3';className?:string}) {
  const Heading=level
  return <HeaderLayout className={cn('ui-section-header',className)} action={action}>
    <Heading className={level==='h2'?'ui-section-title':'ui-subsection-title'}>{title}</Heading>
    {subtitle && <p className="ui-field-hint">{subtitle}</p>}
  </HeaderLayout>
}

// ── EmptyState ────────────────────────────────────────────────────────────────
export function EmptyState({ icon: Icon, title, message }: { icon?: React.ElementType; title?: string; message: string }) {
  return (
    <div className="ui-empty-state" role="status">
      {Icon && (
        <div
          className="h-10 w-10 flex items-center justify-center mb-3"
          style={{ background: 'var(--clavex-50)', borderRadius: 10 }}
        >
          <Icon className="h-5 w-5" style={{ color: 'var(--clavex-700)' }} />
        </div>
      )}
      {title && <p style={{ fontWeight: 600, color: 'var(--clavex-ink)', marginBottom: 4 }}>{title}</p>}
      <p style={{ fontSize: 13, color: 'var(--ui-muted)' }}>{message}</p>
    </div>
  )
}

// ── StatCard ──────────────────────────────────────────────────────────────────
export function StatCard({ label, value, icon: Icon }: { label: string; value: string | number; icon?: React.ElementType; color?: string }) {
  return (
    <Card className="px-5 py-4 flex items-center gap-4">
      {Icon && (
        <div
          className="h-10 w-10 flex items-center justify-center flex-shrink-0"
          style={{ background: 'var(--clavex-50)', borderRadius: 10 }}
        >
          <Icon className="h-5 w-5" style={{ color: 'var(--clavex-700)' }} />
        </div>
      )}
      <div>
        <p style={{ fontSize: 24, fontWeight: 700, color: 'var(--clavex-ink)', letterSpacing: '-0.5px', lineHeight: 1 }}>{value}</p>
        <p style={{ fontSize: 11, color: 'var(--ui-muted)', marginTop: 4, fontWeight: 500, textTransform: 'uppercase', letterSpacing: '0.5px' }}>{label}</p>
      </div>
    </Card>
  )
}

// ── Divider ───────────────────────────────────────────────────────────────────
export function Divider({ className }: { className?: string }) {
  return <div className={cn(className)} style={{ borderTop: '0.5px solid var(--clavex-surface)' }} />
}

// ── AlertBanner ───────────────────────────────────────────────────────────────
export function AlertBanner({ variant = 'info', children, title, icon }: { variant?: 'info' | 'warning' | 'danger' | 'success'; title?: React.ReactNode; icon?: React.ReactNode; children: React.ReactNode }) {
  const styles = {
    success: { background: 'var(--ui-success-surface)', border: '1px solid var(--ui-success-text)', color: 'var(--ui-success-text)' },
    info:    { background: 'var(--ui-info-surface)', border: '1px solid var(--ui-info-text)', color: 'var(--ui-info-text)' },
    warning: { background: 'var(--ui-warning-surface)', border: '1px solid var(--ui-warning-text)', color: 'var(--ui-warning-text)' },
    danger:  { background: 'var(--ui-danger-surface)', border: '1px solid var(--ui-danger-text)', color: 'var(--ui-danger-text)' },
  }
  return (
    <div
      className="ui-alert" data-variant={variant}
      style={{ ...styles[variant], borderRadius: 'var(--clavex-radius-md)', padding: '10px 14px', fontSize: 13 }}
    >
      {icon && <span className="ui-alert-icon" aria-hidden="true">{icon}</span>}
      <div className="ui-alert-content">{title && <p className="ui-alert-title">{title}</p>}{children}</div>
    </div>
  )
}

export function FilterBar({children, label='Filters'}:{children:React.ReactNode;label?:string}) {
  return <div role="group" aria-label={label} className="ui-filter-bar">{children}</div>
}

// Shared compositions retain the existing data and mutation contracts.
export function LoadingState({ message = 'Loading…' }: { message?: string }) { return <div role="status" className="ui-empty-state"><Spinner /><p>{message}</p></div> }
export function ErrorState({ message, retry }: { message: string; retry?: () => void }) { return <AlertBanner variant="danger"><div role="alert"><p>{message}</p>{retry && <Button variant="secondary" onClick={retry}>Try again</Button>}</div></AlertBanner> }
export function ConfirmationDialog({ open, title, description, onConfirm, onClose, loading }: { open: boolean; title: string; description: string; onConfirm: () => void; onClose: () => void; loading?: boolean }) { return <Modal {...{open,title,description,onClose}}><div className="ui-form-actions"><Button variant="secondary" onClick={onClose}>Cancel</Button><Button variant="danger" loading={loading} onClick={onConfirm}>Confirm</Button></div></Modal> }
export function IconButton({ label, children, ...props }: ButtonProps & { label: string }) { return <Button {...props} aria-label={label} title={label}>{children}</Button> }
export function CodeContainer({ children, ...props }: React.HTMLAttributes<HTMLPreElement>) { return <pre {...props} className={cn('ui-code',props.className)}>{children}</pre> }
export function TableContainer({ children, label }: { children: React.ReactNode; label: string }) { return <div role="region" aria-label={label} tabIndex={0} className="ui-table-container">{children}</div> }

export { TabGroup, TabList, Tab, TabPanels, TabPanel, Menu as DropdownMenu, MenuButton as DropdownMenuButton, MenuItems as DropdownMenuItems, MenuItem as DropdownMenuItem } from '@headlessui/react'
export function SearchField(props: InputProps) { return <Input {...props} type="search" /> }
export function FileUpload(props: Omit<InputProps,'type'>) { return <Input {...props} type="file" /> }
export function StatusIndicator({ status, label }: { status:'success'|'warning'|'danger'|'neutral'; label:string }) { return <Badge variant={status === 'success' ? 'green' : status === 'warning' ? 'yellow' : status === 'danger' ? 'red' : 'gray'}>{label}</Badge> }
export function Pagination({ page, pages, onChange }: { page:number; pages:number; onChange:(page:number)=>void }) { return <nav aria-label="Pagination" className="ui-form-actions"><Button variant="secondary" disabled={page<=1} onClick={()=>onChange(page-1)}>Previous</Button><span aria-live="polite">Page {page} of {Math.max(1,pages)}</span><Button variant="secondary" disabled={page>=pages} onClick={()=>onChange(page+1)}>Next</Button></nav> }
