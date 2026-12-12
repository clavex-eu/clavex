import os
"""Synthetic browser regressions for shared console patterns; no live API use."""
import argparse,json,re
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
from console_fixture import Fixture
ap=argparse.ArgumentParser();ap.add_argument('--base',default='http://127.0.0.1:18823');ap.add_argument('--output',type=Path,required=True);args=ap.parse_args();args.output.mkdir(exist_ok=True,parents=True);results=[]
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_EXECUTABLE'),args=['--no-sandbox']);ctx=b.new_context(viewport={'width':1440,'height':900});ctx.set_default_timeout(6000);fixture=Fixture();fixture.auth(ctx);ctx.route('**/*',lambda r:fixture.route(r) if '/api/' in r.request.url else (r.continue_() if urlsplit(r.request.url).hostname=='127.0.0.1' else r.abort()));p=ctx.new_page()
 for route,label,title in [('service-accounts','New account','New service account'),('agent-tokens','Issue token','Issue agent token'),('api-keys','New API key','Create API key'),('app-families','New family','New app family'),('wsfed-rps','New relying party','New relying party'),('clients','New client','New OIDC client'),('groups','New group','Create group'),('ldap','Add connection','Add directory connection')]:
  try:
   p.goto(args.base+'/admin/sandbox/'+route);p.wait_for_timeout(600);trigger=p.get_by_role('button',name=label,exact=True);trigger.wait_for();trigger.click();dialog=p.get_by_role('dialog');dialog.wait_for();assert dialog.is_visible()
   p.wait_for_function("(()=>{const d=document.querySelector('[role=dialog]');return !!d&&d.contains(document.activeElement)})()")
   for _ in range(25):
    p.keyboard.press('Tab');assert p.evaluate("document.querySelector('[role=dialog]').contains(document.activeElement)")
   p.screenshot(path=str(args.output/(route+'-dialog.png')),full_page=True);p.keyboard.press('Escape');p.get_by_role('dialog').wait_for(state='hidden');p.wait_for_timeout(100);assert trigger.evaluate('e=>e===document.activeElement');results.append({'pattern':route,'dialog_focus_escape_restore':'PASS'});print(route,'PASS',flush=True)
  except Exception as e:results.append({'pattern':route,'result':'FAIL','error':str(e).split('Call log:')[0]});print(route,'FAIL',str(e)[:150],flush=True)
 # A supported form submits its unchanged payload through the intercepted API.
 try:
  p.goto(args.base+'/admin/sandbox/groups');p.get_by_role('button',name='New group',exact=True).click();p.get_by_label('Group name',exact=True).fill('Synthetic group');p.get_by_role('dialog').get_by_role('button',name='Create group',exact=True).click();p.wait_for_timeout(300);assert any(x['method']=='POST' and x['path'].endswith('/groups') for x in fixture.requests);assert p.get_by_role('dialog').count()==0;results.append({'pattern':'form-submit','result':'PASS'})
 except Exception as e:results.append({'pattern':'form-submit','result':'FAIL','error':str(e).split('Call log:')[0]})
 # Destructive operations must wait for an explicit dialog decision.
 fixture.mode='populated'
 try:
  p.goto(args.base+'/admin/sandbox/service-accounts');p.wait_for_timeout(600);delete=p.get_by_role('button',name='Delete',exact=True).first;delete.click();p.get_by_role('dialog').wait_for();n=len([x for x in fixture.requests if x['method']=='DELETE']);p.get_by_role('dialog').get_by_role('button',name='Cancel',exact=True).click();assert len([x for x in fixture.requests if x['method']=='DELETE'])==n;delete.click();p.get_by_role('dialog').get_by_role('button',name='Confirm',exact=True).click();p.wait_for_timeout(250);assert len([x for x in fixture.requests if x['method']=='DELETE'])==n+1;results.append({'pattern':'destructive-confirmation','result':'PASS'})
 except Exception as e:results.append({'pattern':'destructive-confirmation','result':'FAIL','error':str(e).split('Call log:')[0]})
 # Error and forbidden states are represented, not silently reported as empty.
 for status in [403,503]:
  fixture.failure=status;p.goto(args.base+'/admin/sandbox/groups');p.wait_for_timeout(2000);results.append({'pattern':f'http-{status}','feedback_visible':p.get_by_text('Access is not permitted' if status==403 else 'This view could not load all required data.',exact=False).count()>0})
 b.close()
(args.output/'receipt.json').write_text(json.dumps(results,indent=2)+'\n');print(json.dumps(results,indent=2))

raise SystemExit(any(x.get("result")=="FAIL" or x.get("feedback_visible") is False for x in results))
