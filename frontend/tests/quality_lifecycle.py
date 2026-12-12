"""Frontend lifecycle regressions with synthetic transport; not backend acceptance."""
import argparse,json,os
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
from console_fixture import Fixture,RESOURCE,USER
p=argparse.ArgumentParser();p.add_argument('--url',required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();a.output.mkdir(exist_ok=True,parents=True)
results=[]
pending=[]
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_EXECUTABLE'),args=['--no-sandbox'])
 f=Fixture('empty');c=b.new_context();f.auth(c,superadmin=False)
 c.add_init_script('''window.__aborted=[];const op=XMLHttpRequest.prototype.open,ab=XMLHttpRequest.prototype.abort;XMLHttpRequest.prototype.open=function(...args){this.__reviewUrl=String(args[1]);return op.apply(this,args)};XMLHttpRequest.prototype.abort=function(){window.__aborted.push(this.__reviewUrl);return ab.apply(this,arguments)};''')
 def route(r):
  path=urlsplit(r.request.url).path
  if path.endswith('/federation/openid-authority'):
   settings={'enabled':False,'trust_anchor_mode':False,'authority_hints':None,'automatic_registration':True,'explicit_registration':True}
   r.fulfill(json={'authority':{'platform_revision':1,'tenant_revision':0,'platform':settings},'bootstrap_preview':settings,'shared_anchors':None});return
  if path.endswith('/federation/subordinates'):
   r.fulfill(json={'subordinates':None});return
  if path.endswith('/federation-credentials'):
   r.fulfill(json=[]);return
  if path.endswith('/oid4vci/configs'):
   r.fulfill(json=[{'id':RESOURCE,'vct':'urn:example:synthetic','display_name':'Synthetic test credential','credential_format':'dc+sd-jwt'}]);return
  if path.endswith('/oid4vci/offers'):
   r.fulfill(json=[{'id':RESOURCE,'vct':'urn:example:synthetic','status':'pending','created_at':'2030-01-01T00:00:00Z','expires_at':'2030-01-01T01:00:00Z','user_id':USER}]);return
  if path.endswith('/qr'):
   r.fulfill(content_type='image/svg+xml',body='<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>');return
  if pending and '/api/' in path and path.endswith(pending[0]):
   pending.append(r);return
  if path.endswith('/ai/config'):
   f.requests.append({'method':r.request.method,'path':path});r.fulfill(json={'configured':False});return
  if '/api/' in path:f.route(r)
  elif urlsplit(r.request.url).hostname=='127.0.0.1':r.continue_()
  else:r.abort()
 c.route('**/*',route);page=c.new_page();page.set_default_timeout(10000);errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
 page.goto(a.url+'/admin/sandbox/ai-assistant');page.wait_for_load_state('networkidle');page.get_by_role('heading',name='AI Assistant',exact=True).wait_for()
 assert len([r for r in f.requests if r['path'].endswith('/ai/config')])==1
 page.wait_for_timeout(200);assert len([r for r in f.requests if r['path'].endswith('/ai/config')])==1
 print('verified checkpoint',len(results)+1,flush=True);results.append({'case':'AI configuration loaded by effect once without a render/request loop','result':'PASS'})
 c.add_init_script('''window.__sockets=[];window.WebSocket=class {
 static OPEN=1;static CONNECTING=0;static CLOSED=3;
 constructor(url){this.url=url;this.readyState=0;window.__sockets.push(this);setTimeout(()=>{if(this.readyState===0){this.readyState=1;this.onopen?.({})}},10)}
 close(code=1000){this.readyState=3;setTimeout(()=>this.onclose?.({code}),50)}
 send(){}
};''')
 page.goto(a.url+'/admin/sandbox/stream');page.wait_for_load_state('networkidle');page.get_by_role('button',name='Connect',exact=True).click();page.get_by_role('button',name='Disconnect',exact=True).wait_for();page.wait_for_timeout(100)
 assert page.evaluate('window.__sockets.length')==1
 assert 'token=' not in page.evaluate('window.__sockets[0].url')
 filt=page.get_by_role('combobox',name='Event type filter');opts=filt.locator('option').evaluate_all('xs=>xs.map(x=>x.value).filter(Boolean)');assert len(opts)>1
 for n,val in enumerate(opts[:2],start=2):
  filt.select_option(val);page.wait_for_timeout(150)
  assert page.evaluate('window.__sockets.length')==n
  assert page.evaluate('window.__sockets.at(-1).readyState')==1
  page.get_by_role('button',name='Disconnect',exact=True).wait_for()
 page.get_by_role('button',name='Disconnect',exact=True).click();page.wait_for_timeout(80);filt.select_option('');page.wait_for_timeout(150)
 assert page.evaluate('window.__sockets.length')==3
 assert page.evaluate('window.__sockets.at(-1).readyState')==3
 page.get_by_role('button',name='Connect',exact=True).click();page.wait_for_timeout(80);assert page.evaluate('window.__sockets.length')==4
 page.get_by_role('link',name='AI Assistant',exact=True).first.click();page.wait_for_url('**/ai-assistant');page.get_by_role('heading',name='AI Assistant',exact=True).wait_for();page.wait_for_timeout(80)
 assert page.evaluate('window.__sockets.at(-1).readyState')==3
 assert not errors,errors
 print('verified checkpoint',len(results)+1,flush=True);results.append({'case':'Cookie-authenticated stream reconnects once per filter change, ignores obsolete socket close, respects manual disconnect, closes on unmount','result':'PASS'})
 page.goto(a.url+'/admin/sandbox/openid-federation');page.wait_for_load_state('networkidle');page.get_by_text('This organization inherits the platform settings.',exact=False).wait_for();assert page.get_by_role('button',name='Save settings',exact=True).is_enabled();assert not page.get_by_text('Something went wrong',exact=True).count()
 results.append({'case':'SQL-authoritative OpenID Federation accepts null empty trust-anchor lists without changing inherited disabled policy','result':'PASS'})
 platform=b.new_context();f.auth(platform,superadmin=True);platform.route('**/*',route);platform_page=platform.new_page();platform_page.goto(a.url+'/admin/federation-infrastructure');platform_page.wait_for_load_state('networkidle');platform_page.get_by_role('heading',name='OpenID Federation shared infrastructure',exact=True).wait_for();assert not platform_page.get_by_text('Something went wrong',exact=True).count();platform.close()
 results.append({'case':'Platform SQL federation management accepts null subordinate lists','result':'PASS'})
 # Cancelling a scoped read on SPA navigation must abort transport and avoid stale updates.
 for view,endpoint in [('billing','/billing'),('custom-domains','/custom-domains'),('credential-analytics','/oid4vci/analytics/summary')]:
  pending[:]=[endpoint];failed=[];page.on('requestfailed',lambda req:failed.append(urlsplit(req.url).path))
  page.goto(a.url+'/admin/sandbox/'+view)
  for _ in range(100):
   if len(pending)>1:break
   page.wait_for_timeout(100)
  assert len(pending)>1,(view,'request did not start')
  page.get_by_role('link',name='AI Assistant',exact=True).first.click();page.wait_for_url('**/ai-assistant');page.get_by_role('heading',name='AI Assistant',exact=True).wait_for()
  assert page.evaluate('(suffix)=>window.__aborted.some(p=>p.split("?")[0].endsWith(suffix))',endpoint),(view,'read was not cancelled')
  for held in pending[1:]:
   try:held.abort()
   except Exception:pass
  pending.clear()
 print('verified checkpoint',len(results)+1,flush=True);results.append({'case':'Billing, custom domains and credential analytics cancel pending scoped reads on unmount','result':'PASS'})
 # A rendered QR has exactly one object URL; closing its dialog releases that URL.
 c.add_init_script("""window.__created=[];window.__revoked=[];const create=URL.createObjectURL.bind(URL),revoke=URL.revokeObjectURL.bind(URL);URL.createObjectURL=b=>{const u=create(b);window.__created.push(u);return u};URL.revokeObjectURL=u=>{window.__revoked.push(u);return revoke(u)};""")
 page.goto(a.url+'/admin/sandbox/credential-offers');page.wait_for_load_state('networkidle');page.get_by_role('button',name='QR',exact=True).first.click();page.get_by_alt_text('Credential offer QR code').wait_for()
 assert page.evaluate('window.__created.length')==1
 page.get_by_role('dialog').get_by_role('button',name='Close',exact=True).click();page.wait_for_timeout(50)
 assert page.evaluate('JSON.stringify(window.__created)===JSON.stringify(window.__revoked)')
 print('verified checkpoint',len(results)+1,flush=True);results.append({'case':'Credential offer QR object URL released when dialog closes','result':'PASS'})
 assert not errors,errors
 c.close();b.close()
(a.output/'results.json').write_text(json.dumps({'scope':'Synthetic frontend lifecycle tests, no backend acceptance','checks':results},indent=2)+'\n');print(json.dumps(results))
