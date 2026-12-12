import os
import json,argparse
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
from console_fixture import Fixture
ap=argparse.ArgumentParser();ap.add_argument('--all',action='store_true');ap.add_argument('--inventory',action='store_true');ap.add_argument('--ids',nargs='+');ap.add_argument('--base',default='http://127.0.0.1:18823');ap.add_argument('--output',type=Path,required=True);args=ap.parse_args();rows=[]
paths=['groups','service-accounts','agent-tokens','api-keys','app-families','wsfed-rps','ldap','openid-federation','cross-org-trust','key-rotation','policy-batch-simulate','pam','device-ca','grants','compliance','scim-compliance','cae-monitor','stream','sessions','custom-domains','credential-analytics','billing']
if args.all:
 import re
 inventory=json.loads((Path(__file__).resolve().parents[2]/'docs/ui/ui-inventory.json').read_text())['routes'];paths=[re.sub(r':[\w]+\??','sandbox',r['path']).removeprefix('/admin/sandbox/') for r in inventory if r['path'].startswith('/admin/:orgSlug/') and not r['layout'] and not r['redirect'] and not r.get('nested') and ':scheme' not in r['path']]
if args.inventory:
 import re
 from console_fixture import ORG,USER,RESOURCE
 inventory=json.loads((Path(__file__).resolve().parents[2]/'docs/ui/ui-inventory.json').read_text())['routes'];paths=[]
 for row in inventory:
  if row['scope']=='public' or row['layout'] or row['redirect'] or (args.ids and row['id'] not in args.ids):continue
  path=row['path'].replace('/euroid/:scheme?/:section?','/euroid');path=re.sub(r':orgSlug\??','sandbox',path);path=re.sub(r':userId\??',USER,path);path=re.sub(r':[\w]+\??',RESOURCE,path);paths.append(path)
assert paths
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_EXECUTABLE'),args=['--no-sandbox']);ctx=b.new_context(viewport={'width':1440,'height':900});fixture=Fixture();fixture.auth(ctx);ctx.route('**/*',lambda r:fixture.route(r) if '/api/' in r.request.url else (r.continue_() if urlsplit(r.request.url).hostname=='127.0.0.1' else r.abort()));p=ctx.new_page()
 for route in paths:
  p.goto(args.base+(route if args.inventory else '/admin/sandbox/'+route));p.wait_for_timeout(650);assert not p.get_by_text('Something went wrong',exact=True).count(), 'Render boundary: '+route;p.add_script_tag(path=os.environ.get('AXE_CORE_PATH',str(Path(__file__).resolve().parents[1]/'node_modules/axe-core/axe.min.js')));result=p.evaluate("async()=>{const r=await axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa','wcag22aa']}});return {violations:r.violations.map(v=>({id:v.id,impact:v.impact,description:v.description,nodes:v.nodes.map(n=>({target:n.target,summary:n.failureSummary}))})),incomplete:r.incomplete.map(v=>({id:v.id,nodes:v.nodes.length})),passes:r.passes.length}}")
  rows.append({'path':route,**result});print(route,[(v['id'],len(v['nodes'])) for v in result['violations']],flush=True)
 b.close()
args.output.write_text(json.dumps(rows,indent=2)+'\n')

raise SystemExit(any(x["violations"] for x in rows))
