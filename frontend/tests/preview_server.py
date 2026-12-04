"""Loopback-only UI review with synthetic APIs. Never connects to Clavex/SQL/Redis.

This test utility injects non-secret frontend presence state only into its own
local origin. It cannot authenticate to a real installation. Never package it.
"""
import argparse,json,threading
from http.server import ThreadingHTTPServer,SimpleHTTPRequestHandler
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit
from console_fixture import Fixture,ORG
ap=argparse.ArgumentParser();ap.add_argument('--dist',type=Path,required=True);ap.add_argument('--port',type=int,default=18831);ap.add_argument('--mode',choices=['empty','populated'],default='populated');args=ap.parse_args();dist=args.dist.resolve();assert (dist/'index.html').is_file();fixture=Fixture(args.mode);lock=threading.Lock()
class Adapter:
 def __init__(self,handler):
  self.handler=handler;h=handler;length=min(int(h.headers.get('Content-Length','0')),1024*1024);raw=h.rfile.read(length) if length else b''
  try:body=json.loads(raw) if raw else {}
  except ValueError:body={}
  self.request=SimpleNamespace(url='http://127.0.0.1:'+str(args.port)+h.path,method=h.command,post_data_json=body,post_data=raw.decode())
 def fulfill(self,status=200,json=None,body=None,**kwargs):
  payload=globals()['json'].dumps(json).encode() if json is not None else (body or '').encode();h=self.handler;h.send_response(status);h.send_header('Content-Type','application/json');h.send_header('Cache-Control','no-store');h.end_headers();h.wfile.write(payload)
class Handler(SimpleHTTPRequestHandler):
 def log_message(self,*args):pass
 def __init__(self,*a,**kw):super().__init__(*a,directory=str(dist),**kw)
 def do_GET(self):
  if urlsplit(self.path).path.startswith('/api/'):
   with lock:fixture.route(Adapter(self))
   return
  path=dist/urlsplit(self.path).path.lstrip('/')
  if path.is_file() and dist in path.resolve().parents and path.name!='index.html':return super().do_GET()
  auth={'state':{'authenticated':True,'orgId':ORG,'orgSlug':'sandbox','email':'operator@example.invalid','isAdmin':True,'isSuperAdmin':True},'version':0}
  injection='<script>localStorage.setItem("clavex-auth",'+json.dumps(json.dumps(auth))+')</script>'
  banner='<div role="status" style="position:fixed;bottom:8px;right:8px;z-index:10000;background:#FAEEDA;color:#854F0B;border:1px solid #854F0B;padding:6px 12px;font:12px system-ui;pointer-events:none">LOCAL UI FIXTURE · synthetic data · no real authentication</div>'
  html=(dist/'index.html').read_text().replace('</head>',injection+'</head>').replace('</body>',banner+'</body>');self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(html.encode())
 def do_POST(self):
  if not urlsplit(self.path).path.startswith('/api/'):self.send_error(404);return
  with lock:fixture.route(Adapter(self))
 do_PUT=do_POST;do_PATCH=do_POST;do_DELETE=do_POST
print(f'SYNTHETIC UI ONLY: http://127.0.0.1:{args.port}/admin/sandbox',flush=True)
ThreadingHTTPServer(('127.0.0.1',args.port),Handler).serve_forever()
