import { useSyncExternalStore, useEffect, type ReactNode } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { useLocation } from 'react-router'
import { ErrorState } from './index'
/** Page-scoped feedback supplements the existing global query-error toast.
 * It does not create requests or change authentication, retry or cache policy. */
export function AdminPageFrame({ children }: { children: ReactNode }) {
  const client=useQueryClient(), cache=client.getQueryCache(), {pathname}=useLocation()
  const errors=useSyncExternalStore(listener=>cache.subscribe(listener),()=>cache.getAll().filter(q=>q.getObserversCount()>0 && q.state.status==='error').map(q=>q.queryHash).sort().join('|'))
  useEffect(()=>{document.querySelector('main')?.scrollTo({top:0});},[pathname])
  const forbidden=cache.getAll().some(q=>q.getObserversCount()>0 && (q.state.error as {response?:{status?:number}})?.response?.status===403)
  return <div className="admin-page-frame">{errors && <div className="mb-5"><ErrorState message={forbidden ? 'Access is not permitted for part of this view. Check your permissions and feature entitlement.' : 'This view could not load all required data. Empty lists may be incomplete.'} retry={()=>{void client.refetchQueries({type:'active'})}} /></div>}{children}</div>
}
