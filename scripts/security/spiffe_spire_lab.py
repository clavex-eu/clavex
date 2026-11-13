#!/usr/bin/env python3
"""Isolated real SPIRE server/agent; loopback and private Unix sockets only.
Never point this at an operational SPIRE installation. All secrets stay under root.
"""
import argparse,json,os,signal,socket,subprocess,time
from pathlib import Path

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--root',required=True,type=Path)
p.add_argument('--binaries',required=True,type=Path)
a=p.parse_args();root=a.root.resolve()
root.mkdir(mode=0o700,parents=True,exist_ok=False)
server=a.binaries.resolve()/'spire-server';agent=a.binaries.resolve()/'spire-agent'
with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
for n in ['server-data','agent-data']:(root/n).mkdir(mode=0o700)
ss=str(root/'server.sock');asock=str(root/'agent.sock')
(root/'server.conf').write_text(f'''server {{
 bind_address = "127.0.0.1"
 bind_port = {port}
 trust_domain = "r1.lab.invalid"
 data_dir = "{root}/server-data"
 socket_path = "{ss}"
 log_level = "WARN"
 ca_ttl = "1h"
 default_x509_svid_ttl = "10m"
}}
plugins {{
 DataStore "sql" {{ plugin_data {{ database_type = "sqlite3" connection_string = "{root}/server-data/store.sqlite3" }} }}
 KeyManager "disk" {{ plugin_data {{ keys_path = "{root}/server-data/keys.json" }} }}
 NodeAttestor "join_token" {{ plugin_data {{}} }}
}}
''')
children=[]
def run(binary,*args):return subprocess.check_output([str(binary),*args],stderr=subprocess.DEVNULL,text=True)
def start(binary,config):
 log=(root/(binary.name+'.private.log')).open('w')
 child=subprocess.Popen([str(binary),'run','-config',str(config)],stdout=log,stderr=log)
 children.append(child);return child
try:
 start(server,root/'server.conf')
 for _ in range(100):
  if (root/'server.sock').exists():break
  if children[0].poll() is not None:raise RuntimeError('isolated SPIRE server exited; inspect private log')
  time.sleep(.1)
 else:raise RuntimeError('isolated SPIRE server socket unavailable')
 token=json.loads(run(server,'token','generate','-socketPath',ss,'-spiffeID','spiffe://r1.lab.invalid/agent','-ttl','600','-output','json'))
 # CLI JSON field names are source-driven; do not expose token value.
 join=token.get('value') or token.get('token')
 if not isinstance(join,str):raise RuntimeError('unexpected token JSON keys: '+','.join(token))
 (root/'join-token').write_text(join);(root/'join-token').chmod(0o600)
 (root/'trust.pem').write_text(run(server,'bundle','show','-socketPath',ss,'-format','pem'))
 (root/'agent.conf').write_text(f'''agent {{
 data_dir = "{root}/agent-data"
 log_level = "WARN"
 trust_domain = "r1.lab.invalid"
 server_address = "127.0.0.1"
 server_port = {port}
 socket_path = "{asock}"
 trust_bundle_path = "{root}/trust.pem"
}}
plugins {{
 KeyManager "disk" {{ plugin_data {{ directory = "{root}/agent-data" }} }}
 NodeAttestor "join_token" {{ plugin_data {{}} }}
 WorkloadAttestor "unix" {{ plugin_data {{}} }}
}}
''')
 log=(root/'spire-agent.private.log').open('w')
 child=subprocess.Popen([str(agent),'run','-config',str(root/'agent.conf'),'-joinTokenFile',str(root/'join-token')],stdout=log,stderr=log);children.append(child)
 registration=run(server,'entry','create','-socketPath',ss,'-parentID','spiffe://r1.lab.invalid/agent','-spiffeID','spiffe://r1.lab.invalid/service/test','-selector','unix:uid:'+str(os.getuid()),'-jwtSVIDTTL','120','-output','json')
 (root/'entry.private.json').write_text(registration)
 for _ in range(150):
  if (root/'agent.sock').exists():
   try:
    value=json.loads(run(agent,'api','fetch','jwt','-socketPath',asock,'-audience','https://issuer.example/probe','-output','json'))
    if value:break
   except subprocess.CalledProcessError:pass
  if any(c.poll() is not None for c in children):raise RuntimeError('isolated SPIRE process exited; inspect private log')
  time.sleep(.2)
 else:raise RuntimeError('SPIRE workload not ready')
 (root/'bundle.json').write_text(run(server,'bundle','show','-socketPath',ss,'-format','spiffe'))
 (root/'ready.json').write_text(json.dumps({'result':'READY','version':'v1.16.0 (verify official artifact and CLI before use)','trust_domain':'r1.lab.invalid','spiffe_id':'spiffe://r1.lab.invalid/service/test','port':port,'server_pid':children[0].pid,'agent_pid':children[1].pid,'node_attestation':'join_token disposable lab','workload_attestation':'unix:uid:'+str(os.getuid()),'insecure_bootstrap':False}))
 print('Isolated SPIRE server/agent READY; no credential output',flush=True)
 def stop(*_):raise KeyboardInterrupt
 signal.signal(signal.SIGTERM,stop)
 while True:time.sleep(1)
except KeyboardInterrupt:pass
finally:
 for child in reversed(children):
  if child.poll() is None:child.terminate()
 for child in reversed(children):
  try:child.wait(timeout=15)
  except subprocess.TimeoutExpired:child.kill();child.wait(timeout=5)
