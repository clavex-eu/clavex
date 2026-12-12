"""Targeted human-review regressions. Local synthetic APIs only; no live auth."""
import argparse,json,os,re
from pathlib import Path
from urllib.parse import urlsplit,parse_qs
from playwright.sync_api import sync_playwright
from console_fixture import Fixture,ORG,USER,RESOURCE
ap=argparse.ArgumentParser();ap.add_argument('--before',default='http://127.0.0.1:18837');ap.add_argument('--after',default='http://127.0.0.1:18841');ap.add_argument('--catalogue',default='http://127.0.0.1:18835');ap.add_argument('--axe',default=os.environ.get('AXE_CORE_PATH'));ap.add_argument('--output',type=Path,required=True);a=ap.parse_args();a.output.mkdir(exist_ok=True,parents=True);rows=[];shots=[];ax=[];filter_queries={}
NAMES=['A long managed review group with a readable name','SyntheticOpaqueGroupIdentifierWithoutSpacesForWrappingVerification','Unmanaged review group']
class ReviewFixture(Fixture):
 def __init__(self,mode='populated',permissions=None):super().__init__(mode);self.urls=[];self.pending_permissions=[];self.hold_permissions=False;self.permission_failure=False;self.permissions=permissions if permissions is not None else self.permissions
 def route(self,r):
  path=urlsplit(r.request.url).path;self.urls.append({'method':r.request.method,'url':r.request.url})
  if path.endswith('/my-admin-permissions'):
   if self.hold_permissions:self.pending_permissions.append(r);return
   if self.permission_failure:r.fulfill(status=503,json={'message':'Synthetic permissions unavailable'});return
  if r.request.method=='GET' and path.endswith('/groups'):
   r.fulfill(json=[{'id':f'33333333-3333-4333-8333-{i+1:012d}','name':name,'description':'Synthetic presentation test','member_count':0,'is_system':False,'managed_by':['k8s-operator','provider-with-a-very-long-identifier.example.invalid',None][i],'managed_ref':'namespace/review-resource'} for i,name in enumerate(NAMES)]);return
  if r.request.method=='GET' and re.search(r'/groups/[^/]+/(members|roles)$',path):r.fulfill(json=[]);return
  if path.endswith('/compliance/scim/audit'):
   r.fulfill(json={'events':[{'id':1,'event_id':'synthetic-event','time':'2030-01-02T03:04:00Z','action':'scim.user.deactivate','provider':'azure_ad','resource_id':USER,'ip_address':'192.0.2.1','status':'success'}],'next_cursor':0,'total':1,'provider_counts':{},'action_counts':{},'generated_at':'2030-01-02T04:00:00Z','compliance_refs':[],'anomalies':[{'severity':v,'detected_at':'2030-01-02T04:00:00Z','window_start':'2030-01-02T03:00:00Z','window_end':'2030-01-02T04:00:00Z','count':12,'rule':'synthetic mass deprovisioning rule','regulation':'Synthetic audit context'} for v in ['warning','critical']]});return
  return super().route(r)
def settle(p):
 p.wait_for_load_state('networkidle');p.evaluate('document.fonts.ready');p.wait_for_timeout(120);assert not p.get_by_text('Something went wrong',exact=True).count();assert not p.get_by_text('Invalid Date',exact=False).count()
def context(browser,f,w=1440):
 c=browser.new_context(viewport={'width':w,'height':900 if w>800 else 844},locale='en-GB',timezone_id='UTC');f.auth(c,superadmin=False)
 c.route('**/*',lambda r:f.route(r) if '/api/' in r.request.url else (r.continue_() if urlsplit(r.request.url).hostname=='127.0.0.1' else r.abort()));return c
def capture(p,phase,case,w,state='default'):
 name=f'{case}-{w}-{state}-{phase}.png';p.screenshot(path=str(a.output/name));shots.append({'file':name,'phase':phase,'case':case,'route':urlsplit(p.url).path,'viewport':[w,900 if w>800 else 844],'state':state,'synthetic':True})
def axe(p,case):
 if not a.axe:return
 p.add_script_tag(path=a.axe);result=p.evaluate("async()=>{const r=await axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa','wcag22aa']}});return {violations:r.violations.map(v=>({id:v.id,impact:v.impact,nodes:v.nodes.map(n=>({target:n.target,summary:n.failureSummary}))})),incomplete:r.incomplete.map(v=>({id:v.id,count:v.nodes.length}))}}")
 ax.append({'case':case,**result});(a.output/'partial-results.json').write_text(json.dumps({'checks':rows,'screenshots':shots,'axe':ax},indent=2)+'\n');assert not result['violations'],(case,result['violations'])
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_EXECUTABLE'),args=['--no-sandbox'])
 cases=['groups','roles','clients','scim-compliance','api-keys','lockout-admin','device-ca','stream','service-accounts','key-rotation','custom-domains','billing','passkey-exchange']
 for w in [1440,390]:
  for case in cases:
   # Workflow hierarchy is desktop evidence; responsive core issues get both sizes.
   if w==390 and case in ['roles','clients','lockout-admin','device-ca','stream','service-accounts','key-rotation','passkey-exchange']:continue
   for phase,base in [('before',a.before),('after',a.after)]:
    f=ReviewFixture();c=context(b,f,w);p=c.new_page();p.goto(base+'/admin/sandbox/'+case);settle(p);capture(p,phase,case,w)
    if phase=='after':
     assert not p.evaluate('document.documentElement.scrollWidth>innerWidth+2'),case
     if case=='groups':
      assert p.get_by_text('No group selected',exact=True).count();assert len(NAMES)==p.locator('.ui-resource-name').count()
      for name in NAMES:
       el=p.get_by_role('button',name=re.compile(re.escape(name))).first;el.click();settle(p);assert p.locator('.ui-resource-name').filter(has_text=name).first.is_visible()
      badge=p.locator('.ui-managed-badge').first;assert badge.get_attribute('title').find('Kubernetes')>=0;assert badge.locator('span').first.evaluate('e=>getComputedStyle(e).whiteSpace')=='nowrap'
     if case=='api-keys':
      button=p.get_by_role('button',name='New API key',exact=True);assert button.is_enabled()
      if w==1440:assert button.bounding_box()['height']<50
      button.click();p.get_by_role('dialog').wait_for();p.keyboard.press('Escape')
     if case=='scim-compliance':
      assert p.locator('.ui-alert[data-variant=warning]').count()==1;assert p.locator('.ui-alert[data-variant=danger]').count()==1
      for t in ['From','To']:
       lab=p.locator('label').filter(has_text=re.compile('^'+t+'$'));assert lab.evaluate('e=>getComputedStyle(e).whiteSpace')=='nowrap'
      if w==1440:
       boxes=[p.get_by_label(v,exact=True).bounding_box() for v in ['Directory provider filter','Audit action filter','Start date and time','End date and time']];assert max(x['y'] for x in boxes)-min(x['y'] for x in boxes)<3;assert min(x['width'] for x in boxes)>190
     expected={'lockout-admin':[('Send link','primary')],'device-ca':[('Save','primary')],'stream':[('Connect','primary')],'service-accounts':[('Rotate','secondary'),('Delete','danger')],'key-rotation':[('Save','primary')]}
     for name,var in expected.get(case,[]):assert p.get_by_role('button',name=name,exact=True).first.get_attribute('data-variant')==var,(case,name)
     if case in ['custom-domains','billing']:
      assert p.get_by_role('heading',name='Custom Domains' if case=='custom-domains' else 'Usage & Billing',exact=True).count();assert not any(t in p.locator('body').inner_text() for t in ['Domini personalizzati','Consumo & Fatturazione','Aggiorna','Certificato proprio'])
     axe(p,f'{case}-{w}-populated');rows.append({'case':case,'width':w,'state':'populated','result':'PASS'})
    if case=='custom-domains':
     p.get_by_role('button',name='Certificato' if phase=='before' else 'Certificate',exact=True).click();p.get_by_role('dialog').wait_for();capture(p,phase,case,w,'certificate-dialog-empty')
     if phase=='after':
      assert p.get_by_label('Certificate (PEM)',exact=True).input_value()=='';assert p.get_by_label('Private key (PEM)',exact=True).input_value()=='';axe(p,f'custom-domain-certificate-labels-{w}')
     p.keyboard.press('Escape')
    if case=='groups':
     p.get_by_role('button',name=re.compile(re.escape(NAMES[0]))).first.click();settle(p);capture(p,phase,case,w,'selected')
    c.close();print(phase,case,w,'PASS',flush=True)
 # Read-only, failed and loading authority: same existing security permission contract.
 for phase,base in [('before',a.before),('after',a.after)]:
  for w in [1440,390]:
   f=ReviewFixture(permissions=['security:read']);c=context(b,f,w);p=c.new_page();p.goto(base+'/admin/sandbox/api-keys');settle(p);button=p.get_by_role('button',name='New API key',exact=True)
   if phase=='after':assert button.is_disabled();assert p.get_by_role('button',name='Revoke',exact=True).first.is_disabled();axe(p,f'api-keys-readonly-{w}')
   capture(p,phase,'api-keys',w,'readonly');assert not any(x['method']=='POST' for x in f.urls);c.close()
 for mode in ['loading','failure']:
  f=ReviewFixture();f.hold_permissions=mode=='loading';f.permission_failure=mode=='failure';c=context(b,f);p=c.new_page();p.goto(a.after+'/admin/sandbox/api-keys');p.get_by_role('button',name='New API key',exact=True).wait_for();assert p.get_by_role('button',name='New API key',exact=True).is_disabled()
  if mode=='loading':
   f.hold_permissions=False
   for r in f.pending_permissions:f.route(r)
   p.wait_for_timeout(200);assert p.get_by_role('button',name='New API key',exact=True).is_enabled()
  rows.append({'case':'api-key-permission-'+mode,'result':'PASS'});c.close()
 # Filter query parity before/after, including clear. No mutation is made.
 for phase,base in [('before',a.before),('after',a.after)]:
  f=ReviewFixture();c=context(b,f);p=c.new_page();p.goto(base+'/admin/sandbox/scim-compliance');settle(p)
  p.get_by_label('Directory provider filter',exact=True).select_option('azure_ad');p.get_by_label('Audit action filter',exact=True).select_option('scim.user.deactivate');p.get_by_label('Start date and time',exact=True).fill('2030-01-02T03:00');p.get_by_label('End date and time',exact=True).fill('2030-01-02T04:00');settle(p)
  paths=[parse_qs(urlsplit(x['url']).query) for x in f.urls if '/compliance/scim/audit?' in x['url']];assert paths[-1]['provider']==['azure_ad'] and paths[-1]['since']==['2030-01-02T03:00:00.000Z'];selected=paths[-1];p.get_by_role('button',name='Clear',exact=True).click();settle(p);clear_values=[p.get_by_label(v,exact=True).input_value() for v in ['Directory provider filter','Audit action filter','Start date and time','End date and time']];assert clear_values==['','','',''];assert {'limit':['50']} in paths;filter_queries[phase]={'selected':selected,'cleared_values':clear_values,'initial_query':{'limit':['50']},'clear_semantics':'initial query may be reused from the existing 30-second React Query cache'};c.close()
 assert filter_queries['before']==filter_queries['after'];rows.append({'case':'filter-query-and-clear-parity','result':'PASS'})
 # Narrow stress widths without regenerating the screenshot archive.
 for w in [320,768]:
  for route in ['groups','scim-compliance','api-keys']:
   f=ReviewFixture();c=context(b,f,w);p=c.new_page();p.goto(a.after+'/admin/sandbox/'+route);settle(p);assert not p.evaluate('document.documentElement.scrollWidth>innerWidth+2');rows.append({'case':route+'-narrow','width':w,'result':'PASS'});c.close()
 # Shared multi-action header and all alert variants in the existing developer catalogue.
 for w in [1440,390]:
  p=b.new_page(viewport={'width':w,'height':900 if w==1440 else 844});p.goto(a.catalogue+'/ui-catalog.html');settle(p);header=p.get_by_role('heading',name='Long-description header',exact=True).locator('../..');save=p.get_by_role('button',name='Save changes',exact=True);audit=p.get_by_role('button',name='View audit history',exact=True)
  if w==1440:assert save.bounding_box()['height']<50 and audit.bounding_box()['height']<50
  header.scroll_into_view_if_needed();capture(p,'after','shared-components',w);axe(p,f'catalogue-{w}');rows.append({'case':'multi-action-header-and-semantic-alerts','width':w,'result':'PASS'});p.close()
 b.close()
(a.output/'results.json').write_text(json.dumps({'checks':rows,'screenshots':shots,'axe':ax,'filter_queries':filter_queries,'scope':'synthetic frontend only; backend/auth/entitlement behavior unchanged'},indent=2)+'\n')
