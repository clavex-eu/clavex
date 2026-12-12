import os
"""Local synthetic console visual inventory; never backend acceptance."""
import argparse,json,re
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
from console_fixture import Fixture,ORG,USER,RESOURCE
p=argparse.ArgumentParser();p.add_argument('--base',default='http://127.0.0.1:18820');p.add_argument('--output',type=Path,required=True);p.add_argument('--mode',default='empty');p.add_argument('--ids',nargs='+');p.add_argument('--verify-only',action='store_true');p.add_argument('--width',type=int,default=1440);p.add_argument('--height',type=int);args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True)
root=Path(__file__).resolve().parents[2];inventory=json.loads((root/'docs/ui/ui-inventory.json').read_text());records=[]
with sync_playwright() as pw:
 browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_EXECUTABLE'),args=['--no-sandbox']);context=browser.new_context(viewport={'width':args.width,'height':args.height or (1080 if args.width==1920 else 800 if args.width==1280 else 844 if args.width<768 else 900)});fixture=Fixture(args.mode);fixture.auth(context)
 context.route('**/*',lambda r:fixture.route(r) if '/api/' in r.request.url else (r.continue_() if urlsplit(r.request.url).hostname=='127.0.0.1' else r.abort()))
 for row in inventory['routes']:
  if row['scope']=='public' or row['layout'] or row['redirect']:continue
  if args.ids and row['id'] not in args.ids:continue
  path=row['path'].replace('/euroid/:scheme?/:section?','/euroid');path=re.sub(r':orgSlug\??','sandbox',path);path=re.sub(r':userId\??',USER,path);path=re.sub(r':[\w]+\??',RESOURCE,path)
  page=context.new_page();errors=[];page.on('pageerror',lambda e:errors.append(str(e)));page.goto(args.base+path);page.wait_for_load_state('networkidle');page.evaluate('document.fonts.ready');page.evaluate('async()=>{await new Promise(requestAnimationFrame);await new Promise(requestAnimationFrame)}')
  record={'id':row['id'],'path':path,'errors':errors.copy(),'body_chars':len(page.locator('body').inner_text()),'render_boundary':page.get_by_text('Something went wrong',exact=True).count()>0,'invalid_date':page.get_by_text('Invalid Date',exact=False).count()>0,'overflow':page.evaluate('document.documentElement.scrollWidth>innerWidth+2'),'unknown':fixture.unknown.copy()}
  if not args.verify_only:page.screenshot(path=str(args.output/(row['id']+'.png')),full_page=True)
  main=page.locator('main').first;segments=[]
  if main.count() and not args.verify_only:
   size=main.evaluate('e=>({height:e.clientHeight,total:e.scrollHeight})')
   if size['height']>0 and size['total']>size['height']+20:
    for i,y in enumerate(range(0,size['total'],max(200,size['height']-60))):
     main.evaluate('(e,y)=>e.scrollTo({top:y,behavior:"instant"})',y);page.wait_for_timeout(80);name=row['id']+f'-segment-{i:02}.png';page.screenshot(path=str(args.output/name));segments.append(name)
  record['scroll_segments']=segments;records.append(record);page.close();print(row['id'],path,errors,flush=True)
 browser.close()
(args.output/'receipt.json').write_text(json.dumps({'mode':args.mode,'width':args.width,'records':records,'fixture_requests':fixture.requests,'unmodeled':sorted(set(fixture.unknown))},indent=2)+'\n')

raise SystemExit(any(row['errors'] or row['render_boundary'] or row['invalid_date'] or row['overflow'] for row in records) or bool(fixture.unknown))
