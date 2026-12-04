"""Staged action hierarchy and confirmation preservation; synthetic GETs only."""
import argparse,json,os
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
from console_fixture import Fixture,RESOURCE
ap=argparse.ArgumentParser();ap.add_argument('--before',default='http://127.0.0.1:18837');ap.add_argument('--after',default='http://127.0.0.1:18844');ap.add_argument('--output',type=Path,required=True);a=ap.parse_args();a.output.mkdir(exist_ok=True,parents=True);rows=[];shots=[]
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_EXECUTABLE'),args=['--no-sandbox'])
 for state in ['rotating','cutover_ready']:
  for phase,base in [('before',a.before),('after',a.after)]:
   c=b.new_context(viewport={'width':1440,'height':900});f=Fixture('populated');f.auth(c);mutations=[]
   def route(r):
    if '/api/' not in r.request.url:
     return r.continue_() if urlsplit(r.request.url).hostname=='127.0.0.1' else r.abort()
    if r.request.method!='GET':mutations.append(r.request.method);r.abort();return
    if r.request.url.endswith(('/pam/ssh-ca/rotation','/devices/ca/rotation')):r.fulfill(json={'id':RESOURCE,'state':state,'old_ca_fingerprint':'11'*32,'new_ca_fingerprint':'22'*32,'started_at':'2030-01-01T00:00:00Z'});return
    f.route(r)
   c.route('**/*',route);p=c.new_page();p.goto(base+'/admin/sandbox/key-rotation');p.wait_for_load_state('networkidle');label='Mark propagation ready' if state=='rotating' else 'Complete rotation';button=p.get_by_role('button',name=label,exact=True).first;button.wait_for();button.scroll_into_view_if_needed()
   if phase=='after':assert button.get_attribute('data-variant')=='primary';assert p.get_by_role('button',name='Abort',exact=True).first.get_attribute('data-variant')=='danger'
   button.click();confirm=p.get_by_role('button',name='Confirm mark ready' if state=='rotating' else 'Confirm complete',exact=True);assert confirm.is_disabled();p.get_by_placeholder('Type CONFIRM',exact=True).fill('CONFIRM');assert confirm.is_enabled();file=f'rotation-{state}-{phase}.png';p.screenshot(path=str(a.output/file));shots.append({'file':file,'case':'UX-F06','phase':phase,'route':'/admin/sandbox/key-rotation','viewport':[1440,900],'state':state+'; typed confirmation, no issuance or rotation submitted'});p.get_by_role('button',name='Cancel',exact=True).first.click();p.get_by_role('button',name='Abort',exact=True).first.click();p.get_by_role('dialog').wait_for();p.get_by_role('dialog').get_by_role('button',name='Cancel',exact=True).click();assert not mutations;rows.append({'phase':phase,'state':state,'typed_confirmation_and_abort_cancel':'PASS','mutations':0});c.close()
 b.close()
(a.output/'results.json').write_text(json.dumps({'checks':rows,'screenshots':shots},indent=2)+'\n')
