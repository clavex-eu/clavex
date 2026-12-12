import os
"""Focused loading, fields, empty-detail geometry and secret presentation checks."""
import argparse,json,re
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
from console_fixture import Fixture
ap=argparse.ArgumentParser();ap.add_argument('--base',default='http://127.0.0.1:18832');ap.add_argument('--output',type=Path,required=True);a=ap.parse_args();a.output.mkdir(exist_ok=True,parents=True);rows=[]
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_EXECUTABLE'),args=['--no-sandbox']);c=b.new_context(viewport={'width':1440,'height':900},permissions=['clipboard-read','clipboard-write']);c.set_default_timeout(8000);f=Fixture();f.auth(c);held=[]
 def intercept(r):
  if '/api/' in r.request.url:
   if urlsplit(r.request.url).path.endswith('/groups') and r.request.method=='GET' and block[0]:held.append(r)
   else:f.route(r)
  elif urlsplit(r.request.url).hostname=='127.0.0.1':r.continue_()
  else:r.abort()
 block=[True];c.route('**/*',intercept);p=c.new_page();p.goto(a.base+'/admin/sandbox/groups');p.get_by_role('status',name='Loading',exact=True).first.wait_for();rows.append({'state':'loading','result':'PASS'});block[0]=False
 for r in held:f.route(r)
 p.get_by_text('No group selected',exact=True).wait_for();geometry=p.get_by_text('No group selected',exact=True).locator('..').evaluate('e=>{const a=e.getBoundingClientRect(),b=e.parentElement.getBoundingClientRect();return {x:Math.abs((a.left+a.width/2)-(b.left+b.width/2)),y:Math.abs((a.top+a.height/2)-(b.top+b.height/2))}}');assert geometry['x']<2 and geometry['y']<2;rows.append({'state':'master-detail-centered','result':'PASS','offset':geometry});assert p.evaluate("getComputedStyle(document.querySelector('main').parentElement).backgroundColor")=='rgb(240, 250, 246)';rows.append({'state':'mint-canvas','result':'PASS'})
 p.get_by_role('button',name='New group',exact=True).click();d=p.get_by_role('dialog');n=len([x for x in f.requests if x['method']=='POST']);d.get_by_role('button',name='Create group',exact=True).click();assert len([x for x in f.requests if x['method']=='POST'])==n;assert not d.get_by_label('Group name',exact=True).evaluate('e=>e.validity.valid');rows.append({'state':'native-required-validation','result':'PASS'});p.keyboard.press('Escape')
 p.goto(a.base+'/admin/sandbox/ldap');p.get_by_role('button',name='Add connection',exact=True).wait_for();assert p.get_by_role('button',name='Add connection',exact=True).count()==1;rows.append({'state':'single-primary-action','result':'PASS'})
 p.goto(a.base+'/admin/sandbox/branding');p.get_by_text('Brand identity',exact=True).wait_for();dupes=p.evaluate("(()=>{const ids=[...document.querySelectorAll('input[id],select[id],textarea[id]')].map(e=>e.id);return ids.filter((id,i)=>ids.indexOf(id)!==i)})()");assert not dupes;rows.append({'state':'repeated-field-ids','result':'PASS'})
 p.goto(a.base+'/admin/sandbox/service-accounts');p.get_by_role('button',name='New account',exact=True).click();d=p.get_by_role('dialog');d.get_by_label(re.compile('^Name')).fill('Synthetic service account');d.get_by_role('button',name='Create',exact=True).click();p.get_by_role('dialog').wait_for(state='hidden');marker='SYNTHETIC-ONE-TIME-NOT-A-CREDENTIAL';assert marker not in p.locator('body').inner_text();p.get_by_role('button',name='Show or hide client secret',exact=True).click();assert marker in p.locator('body').inner_text();p.get_by_role('button',name='Show or hide client secret',exact=True).click();assert marker not in p.locator('body').inner_text();p.get_by_role('button',name='Copy client secret',exact=True).click();assert p.evaluate('navigator.clipboard.readText()')==marker;p.get_by_role('button',name='Dismiss',exact=True).click();assert marker not in p.locator('body').inner_text();p.reload();p.wait_for_timeout(500);assert marker not in p.locator('body').inner_text();assert not any('client_secret' in x for x in f.created.values());rows.append({'state':'one-time-secret-masking-reveal-dismiss-no-get','result':'PASS','synthetic_marker_only':True})
 # Read-only presentation is not a backend RBAC acceptance claim.
 readonly=b.new_context(viewport={'width':1440,'height':900});readonly.set_default_timeout(8000);rf=Fixture();rf.permissions=['security:read'];rf.auth(readonly,superadmin=False);readonly.route('**/*',lambda r:rf.route(r) if '/api/' in r.request.url else (r.continue_() if urlsplit(r.request.url).hostname=='127.0.0.1' else r.abort()));rp=readonly.new_page();rp.goto(a.base+'/admin/sandbox/api-keys');button=rp.get_by_role('button',name='New API key',exact=True);button.wait_for();assert button.is_disabled();assert 'security:write' not in rf.permissions;rows.append({'state':'read-only-entitlement-view','result':'PASS','frontend_fixture_only':True,'limitation':'Creation disabled using existing security:write permission; backend remains authoritative.'});readonly.close()
 # Long labels and a large list use the existing paged response contract.
 users=[{'id':f'00000000-0000-4000-8000-{i:012d}','email':f'synthetic-identity-with-a-long-label-{i}@example.invalid','first_name':'Synthetic long display name','last_name':str(i),'is_active':True,'created_at':'2030-01-01T00:00:00Z'} for i in range(150)]
 p.route('**/organizations/*/users*',lambda r:r.fulfill(json={'items':users,'total':150,'page':1,'page_size':150}));p.goto(a.base+'/admin/sandbox/users');p.wait_for_timeout(600);assert p.get_by_text(re.compile('^synthetic-identity-with-a-long-label-')).count()>=100;assert not p.evaluate('document.documentElement.scrollWidth>innerWidth+2');p.screenshot(path=str(a.output/'large-list.png'));rows.append({'state':'long-labels-large-list','rows_rendered':p.get_by_text(re.compile('^synthetic-identity-with-a-long-label-')).count(),'result':'PASS'});
 b.close()
a.output.joinpath('receipt.json').write_text(json.dumps(rows,indent=2)+'\n');print(json.dumps(rows,indent=2))
