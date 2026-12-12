"""Actual-view responsive action regression; synthetic local API responses only."""
import argparse,json,os,re
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
from console_fixture import Fixture,RESOURCE,USER
ap=argparse.ArgumentParser();ap.add_argument('--before',default='http://127.0.0.1:18844');ap.add_argument('--after',required=True);ap.add_argument('--output',type=Path,required=True);ap.add_argument('--axe',default=os.environ.get('AXE_CORE_PATH'));a=ap.parse_args();a.output.mkdir(exist_ok=True,parents=True);rows=[];shots=[];axes=[]
NAME='A long managed review group with a readable name'
class Data(Fixture):
 def __init__(self):super().__init__('populated');self.urls=[]
 def route(self,r):
  self.urls.append({'method':r.request.method,'url':r.request.url});assert r.request.method=='GET','No real mutations in responsive acceptance'
  path=urlsplit(r.request.url).path
  if path.endswith('/groups'):r.fulfill(json=[{'id':RESOURCE,'name':NAME,'description':'Synthetic group description for responsive detail actions','member_count':0,'is_system':False,'managed_by':'k8s-operator','managed_ref':'namespace/review-resource'}]);return
  if re.search(r'/groups/[^/]+/(members|roles)$',path):r.fulfill(json=[]);return
  if path.endswith('/compliance/scim/audit'):
   r.fulfill(json={'events':[{'id':1,'event_id':'synthetic-event','time':'2030-01-02T03:04:00Z','action':'scim.user.deactivate','provider':'azure_ad','resource_id':USER,'ip_address':'192.0.2.1','status':'success'}],'next_cursor':0,'total':1,'provider_counts':{},'action_counts':{},'generated_at':'2030-01-02T04:00:00Z','compliance_refs':[],'anomalies':[{'severity':'warning','detected_at':'2030-01-02T04:00:00Z','window_start':'2030-01-02T03:00:00Z','window_end':'2030-01-02T04:00:00Z','count':12,'rule':'synthetic mass deprovisioning rule','regulation':'Synthetic audit context'}]});return
  super().route(r)
def settle(p):
 p.wait_for_load_state('networkidle');p.evaluate('document.fonts.ready');p.wait_for_timeout(100);assert not p.get_by_text('Something went wrong',exact=True).count();assert not p.get_by_text('Invalid Date',exact=False).count()
def readable(button):
 return button.evaluate(r'''e=>{
 const s=getComputedStyle(e),words=[],walker=document.createTreeWalker(e,NodeFilter.SHOW_TEXT);
 while(walker.nextNode()) { const n=walker.currentNode;
  if(n.parentElement.closest('.sr-only,[aria-hidden=true]'))continue;
  for(const match of n.textContent.matchAll(/\S+/g)){const r=document.createRange();r.setStart(n,match.index);r.setEnd(n,match.index+match[0].length);const rects=[...r.getClientRects()].filter(x=>x.width>.1&&x.height>.1);words.push({text:match[0],rects:rects.length,tops:rects.map(x=>Math.round(x.top*10)/10)})}
 }
 const tops=words.flatMap(x=>x.tops);return {label:e.innerText,words,fragmented:words.some(x=>x.rects!==1),singleLine:tops.length===0||Math.max(...tops)-Math.min(...tops)<2,width:e.getBoundingClientRect().width,height:e.getBoundingClientRect().height,iconWidths:[...e.querySelectorAll('svg')].map(x=>x.getBoundingClientRect().width)}
}''')
def context(b,f,w):
 c=b.new_context(viewport={'width':w,'height':900 if w>=768 else 844},locale='en-GB',timezone_id='UTC');f.auth(c,superadmin=False);c.route('**/*',lambda r:f.route(r) if '/api/' in r.request.url else (r.continue_() if urlsplit(r.request.url).hostname=='127.0.0.1' else r.abort()));return c
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_EXECUTABLE'),args=['--no-sandbox'])
 for w in [320,390,768,1440]:
  for route,labels in [('groups',['Delete group']),('scim-compliance',['Refresh','Export CSV']),('custom-domains',['Refresh']),('billing',['Refresh'])]:
   for phase,base in [('before',a.before),('after',a.after)]:
    f=Data();c=context(b,f,w);p=c.new_page();p.goto(base+'/admin/sandbox/'+route);settle(p)
    if route=='groups':p.get_by_role('button',name=re.compile(re.escape(NAME))).click();settle(p)
    buttons=[p.get_by_role('button',name=re.compile('^'+re.escape(label)+'$',re.I)).first for label in labels]
    results=[readable(x) for x in buttons];overflow=p.evaluate('document.documentElement.scrollWidth>innerWidth+2');layout=None
    if phase=='after':
     assert not overflow,(route,w,'overflow');assert all(not x['fragmented'] and x['singleLine'] for x in results),(route,w,results);assert all(all(n>0 for n in x['iconWidths']) for x in results)
     header=buttons[0].locator('xpath=ancestor::div[contains(concat(" ",normalize-space(@class)," ")," ui-action-header ")][1]');assert header.count()==1
     heading=header.locator('.ui-page-heading').bounding_box();actions=header.locator('.ui-action-group').bounding_box();layout={'heading':heading,'actions':actions,'rows':len(set(round(x.bounding_box()['y']) for x in buttons))}
     if w<640:assert actions['y']>=heading['y']+heading['height']-1,(route,w,layout)
     if route=='groups':assert buttons[0].get_attribute('data-variant')=='danger';assert p.locator('.ui-managed-badge').first.get_attribute('title').find('Kubernetes')>=0
     if route=='scim-compliance':assert p.locator('.ui-alert[data-variant=warning]').count()==1
    # Capture the affected header, rather than a far-off selection list on mobile.
    if route=='groups':buttons[0].evaluate('e=>e.scrollIntoView({block:"center",behavior:"instant"})')
    else:p.locator('main').first.evaluate('e=>e.scrollTo({top:0,behavior:"instant"})')
    p.wait_for_timeout(120);file=f'{route}-{w}-{phase}.png';p.screenshot(path=str(a.output/file));shots.append({'file':file,'route':'/admin/sandbox/'+route,'phase':phase,'viewport':[w,900 if w>=768 else 844],'state':'populated selected detail' if route=='groups' else 'populated warning and audit' if route=='scim-compliance' else 'populated page'})
    if phase=='after':
     if a.axe:
      p.add_script_tag(path=a.axe);r=p.evaluate("async()=>{const r=await axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa','wcag22aa']}});return {violations:r.violations.map(v=>({id:v.id,nodes:v.nodes.map(n=>({target:n.target,summary:n.failureSummary}))})),incomplete:r.incomplete.map(v=>v.id)}}");axes.append({'route':route,'width':w,**r});assert not r['violations'],(route,w,r)
     if w==390:
      if route=='groups':buttons[0].click();p.get_by_role('dialog').wait_for();p.get_by_role('dialog').get_by_role('button',name='Cancel',exact=True).click();assert not any(x['method']!='GET' for x in f.urls)
      else:
       before=len(f.urls);buttons[0].click();settle(p);assert len(f.urls)>before
       if route=='scim-compliance':
        with p.expect_download() as download:buttons[1].click()
        assert download.value.suggested_filename.endswith('.csv');assert download.value.failure() is None
    rows.append({'phase':phase,'route':route,'width':w,'labels':results,'header_layout':layout,'document_overflow':overflow,'result':'PASS' if phase=='after' else 'BASELINE_OBSERVATION'});c.close();(a.output/'partial.json').write_text(json.dumps({'checks':rows,'screenshots':shots,'axe':axes},indent=2)+'\n');print(phase,route,w,flush=True)
 # Representative equivalent resource and operational headers; no broad route sweep.
 for w in [390,1440]:
  for route in ['users','roles','clients','service-accounts','device-ca','lockout-admin','stream','key-rotation','api-keys']:
   f=Data();c=context(b,f,w);p=c.new_page();p.goto(a.after+'/admin/sandbox/'+route);settle(p);assert not p.evaluate('document.documentElement.scrollWidth>innerWidth+2'),(route,w)
   items=p.locator('button.ui-button:visible');results=[readable(items.nth(i)) for i in range(items.count())];assert not any(x['fragmented'] for x in results),(route,w,results)
   if route=='api-keys':assert p.get_by_role('button',name='New API key',exact=True).is_enabled()
   rows.append({'route':route,'width':w,'equivalent_layout':'PASS','labels':results});c.close()
 f=Data();f.permissions=['security:read'];c=context(b,f,390);p=c.new_page();p.goto(a.after+'/admin/sandbox/api-keys');settle(p);assert p.get_by_role('button',name='New API key',exact=True).is_disabled();rows.append({'case':'read-only-api-key-permission-preserved','result':'PASS'});c.close();b.close()
(a.output/'results.json').write_text(json.dumps({'checks':rows,'screenshots':shots,'axe':axes,'scope':'frontend synthetic fixtures; no backend changes or real credentials'},indent=2)+'\n')
