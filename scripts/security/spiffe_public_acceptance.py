#!/usr/bin/env python3
"""Public-binary SPIRE acceptance on a pre-created disposable R1 LXD project.
Credentials stay in a fresh private directory. No production or release actions.
"""
import argparse,base64,datetime as dt,hashlib,hmac,http.client,http.cookies,ipaddress,json,os,re,secrets,select,socket,socketserver,ssl,subprocess,threading,time,urllib.parse,uuid
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,rsa,padding
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

bridge=os.environ.get('CLAVEX_TEST_BRIDGE_ADDRESS','10.203.61.1')
network=os.environ.get('CLAVEX_TEST_BRIDGE_NETWORK','r1spiffebr0')
assert (bridge,network) in [('10.203.61.1','r1spiffebr0'),('10.203.62.1','r12spiffebr0')]
prefix=bridge.rsplit('.',1)[0]+'.'
def run(*args,**kwargs):return subprocess.check_output(args,text=True,**kwargs).strip()
def b64(raw):return base64.urlsafe_b64encode(raw).decode().rstrip('=')
def decode(raw):return base64.urlsafe_b64decode(raw+'='*(-len(raw)%4))
def write(path,value):
 path.write_bytes(value if isinstance(value,bytes) else value.encode());path.chmod(0o600)
def signed(key,claims):
 head=b64(json.dumps({'alg':'ES256','kid':'r1-client'},separators=(',',':')).encode());body=b64(json.dumps(claims,separators=(',',':')).encode());data=(head+'.'+body).encode();r,s=decode_dss_signature(key.sign(data,ec.ECDSA(hashes.SHA256())));return head+'.'+body+'.'+b64(r.to_bytes(32,'big')+s.to_bytes(32,'big'))

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--revision',required=True);p.add_argument('--root',required=True,type=Path);p.add_argument('--binaries',required=True,type=Path);p.add_argument('--baseline-binaries',required=True,type=Path);p.add_argument('--spire-binaries',required=True,type=Path);p.add_argument('--current',required=True,type=Path);p.add_argument('--next',required=True,type=Path);p.add_argument('--project',required=True);p.add_argument('--evidence',required=True,type=Path)
a=p.parse_args();assert re.fullmatch(r'[0-9a-f]{40}',a.revision),'exact source SHA required';root=a.root.resolve();root.mkdir(mode=0o700,parents=True,exist_ok=False)
assert a.project=='clavex-r1','only the explicitly created disposable project is eligible'
names=['r1-a','r1-b'];host='clavex-r1.lab.invalid';base='https://'+host+':8443';issuer=base+'/r1'
summary={'result':'FAIL','scope':'public schema195, no-license single-org, genuine SPIRE, two independent VM processes','private_binary_used':False,'project':a.project}
def vm(name,*args):return run('lxc','exec',name,'--project',a.project,'--',*args)
def push(name,path,target):subprocess.run(['lxc','file','push',str(path),name+target,'--project',a.project],check=True,stdout=subprocess.DEVNULL)
def sql(q,db='r1_accept'):return run('psql','-X','-h','127.0.0.1','-p','55484','-U','clavex','-d',db,'-At','-v','ON_ERROR_STOP=1','-c',q)
def counts():return sql("SELECT jsonb_build_object('clients',(select count(*) from identity.oidc_clients),'users',(select count(*) from identity.users),'trusts',(select count(*) from identity.cross_org_trusts),'codes',(select count(*) from sessions.authorization_codes),'refresh',(select count(*) from sessions.refresh_tokens),'keys',(select count(*) from identity.admin_api_keys))")
class Relay(socketserver.BaseRequestHandler):
 def handle(self):
  with socket.create_connection(self.server.target,timeout=5) as peer:
   peer.settimeout(None)
   while True:
    ready,_,_=select.select([peer,self.request],[],[],1)
    for source in ready:
     data=source.recv(65536)
     if not data:return
     (self.request if source is peer else peer).sendall(data)
class RelayServer(socketserver.ThreadingTCPServer):allow_reuse_address=True;daemon_threads=True
relays=[]
for source,target in [(15432,55484),(16379,56384)]:
 relay=RelayServer((bridge,source),Relay);relay.target=('127.0.0.1',target);threading.Thread(target=relay.serve_forever,daemon=True).start();relays.append(relay)
ips=[];configs=[];hits=[0,0]
class Connection(http.client.HTTPSConnection):
 def __init__(self,ip,ctx):super().__init__(host,8443,context=ctx,timeout=30);self.ip=ip
 def connect(self):self.sock=self._context.wrap_socket(socket.create_connection((self.ip,self.port),self.timeout),server_hostname=host)
class Client:
 def __init__(self,cert=None):
  self.ctx=ssl.create_default_context(cafile=str(root/'web-ca.pem'));self.cookies={}
  if cert:self.ctx.load_cert_chain(str(cert[0]),str(cert[1]))
 def request(self,path,data=None,form=False,method=None,replica=0,headers=None,cookies=True):
  head=dict(headers or {});head['Host']=host+':8443'
  if cookies:
   if self.cookies:head['Cookie']='; '.join(k+'='+v for k,v in self.cookies.items())
   if 'clavex_csrf'in self.cookies:head['X-CSRF-Token']=self.cookies['clavex_csrf']
  if data is not None:
   head['Content-Type']='application/x-www-form-urlencoded' if form else 'application/json';data=urllib.parse.urlencode(data).encode() if form else json.dumps(data).encode()
  conn=Connection(ips[replica],self.ctx)
  try:
   conn.request(method or ('POST' if data is not None else 'GET'),path,data,head);r=conn.getresponse();raw=r.read();rh=r.getheaders();hits[replica]+=1
   if cookies:
    for k,v in rh:
     if k.lower()=='set-cookie':
      jar=http.cookies.SimpleCookie();jar.load(v)
      for name,item in jar.items():self.cookies[name]=item.value
   return r.status,dict((k.lower(),v) for k,v in rh),raw
  finally:conn.close()
 def json(self,path,data=None,expected=200,**kwargs):
  status,_,raw=self.request(path,data,**kwargs)
  if status!=expected:raise RuntimeError('HTTP '+str(status)+' expected '+str(expected)+' at '+path.split('?')[0])
  return json.loads(raw) if raw else None

def fetch(source,aud=issuer):
 raw=json.loads(run(str(a.spire_binaries/'spire-agent'),'api','fetch','jwt','-socketPath',str(source/'agent.sock'),'-audience',aud,'-output','json',stderr=subprocess.DEVNULL));tokens=[v['svid'] for entry in raw for v in entry.get('svids',[]) if v['spiffe_id']==identity];assert len(tokens)==1;return tokens[0]
def credential(source):
 dest=source/('public-r1-x509-'+uuid.uuid4().hex);dest.mkdir(mode=0o700)
 subprocess.run([str(a.spire_binaries/'spire-agent'),'api','fetch','x509','-socketPath',str(source/'agent.sock'),'-write',str(dest),'-silent'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 for cert in dest.glob('svid.*.pem'):
  leaf=x509.load_pem_x509_certificate(cert.read_bytes())
  if leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)==[identity]:
   key=cert.with_suffix('.key');key.chmod(0o600);return cert,key
 raise RuntimeError('genuine Workload API certificate absent')
def bundle(source):return json.loads(run(str(a.spire_binaries/'spire-server'),'bundle','show','-socketPath',str(source/'server.sock'),'-format','spiffe',stderr=subprocess.DEVNULL))['keys']
def start(n):
 vm(names[n],'systemctl','restart','clavex-r1.service')
 for _ in range(150):
  try:
   if Client().request('/readyz',replica=n)[0]==200:return
  except Exception:pass
  time.sleep(.1)
 raise RuntimeError('public VM readiness failed')
def install(policy,replicas=(0,1)):
 policy['revision']=str(uuid.uuid4());policy['issued_at']=(dt.datetime.now(dt.timezone.utc)-dt.timedelta(seconds=1)).isoformat();policy['expires_at']=(dt.datetime.now(dt.timezone.utc)+dt.timedelta(hours=1)).isoformat()
 raw=json.dumps(policy,separators=(',',':')).encode();pin=hashlib.sha256(raw).hexdigest();write(root/'policy.json',raw)
 for n in replicas:
  configs[n]['auth'].update(spiffe_client_auth_file='/config/policy.json',spiffe_client_auth_sha256=pin);write(root/'config.json',json.dumps(configs[n]));push(names[n],root/'policy.json','/config/policy.json');push(names[n],root/'config.json','/config/config.json');vm(names[n],'chown','nobody:nogroup','/config/policy.json','/config/config.json')
 sql("UPDATE identity.organizations SET settings=settings||jsonb_build_object('spiffe_client_auth_policy_sha256','"+pin+"') WHERE slug='r1'")
 for n in replicas:start(n)
 return pin

def verify(client,data,cid,n=0,cnf=False):
 h,p,s=data['access_token'].split('.');header=json.loads(decode(h));claims=json.loads(decode(p));assert header['alg']=='PS256';keys=client.json('/r1/.well-known/jwks.json',replica=n)['keys'];key=next(k for k in keys if k['kid']==header['kid']);public=rsa.RSAPublicNumbers(int.from_bytes(decode(key['e']),'big'),int.from_bytes(decode(key['n']),'big')).public_key();public.verify(decode(s),(h+'.'+p).encode(),padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=32),hashes.SHA256());assert claims['iss']==issuer and claims['sub']==cid and claims['aud']==[cid] and claims['exp']>time.time();assert ('cnf'in claims)==cnf and 'act'not in claims and 'agent_id'not in claims and 'roles'not in claims
 return claims

try:
 instances=json.loads(run('lxc','list','--project',a.project,'--format','json'))
 assert len(instances)==2 and {v['name'] for v in instances}==set(names) and all(v['type']=='virtual-machine' for v in instances)
 for name in names:
  instance=next(v for v in instances if v['name']==name);addresses=[x['address'] for nic in instance['state']['network'].values() for x in nic['addresses'] if x['family']=='inet' and x['scope']=='global' and x['address'].startswith(prefix)];assert len(addresses)==1;ips.append(addresses[0])
 metadata=run('go','version','-m',str(a.binaries/'clavex'));assert 'github.com/clavex-eu/clavex'in metadata and 'github.com/fcraviolatti/clavex'not in metadata
 spire_version=run(str(a.spire_binaries/'spire-agent'),'--version',stderr=subprocess.STDOUT);assert '1.16.0'in spire_version
 ready=json.loads((a.current/'ready.json').read_text());identity=ready['spiffe_id'];assert ready['result']=='READY' and ready['trust_domain']=='r1.lab.invalid'
 # Authentic v2 migrator/seed, then the adapted public migrator: populated upgrade.
 subprocess.run(['createdb','-h','127.0.0.1','-p','55484','-U','clavex','r1_accept'],check=True)
 secret=secrets.token_hex(32);password=secrets.token_urlsafe(24)
 env={'PATH':os.environ['PATH'],'HOME':str(root),'CLAVEX_DATABASE_DSN':'postgres://clavex@127.0.0.1:55484/r1_accept?sslmode=disable','CLAVEX_AUTH_ADMIN_SECRET':secret,'CLAVEX_SEED_PASSWORD':password}
 with (root/'seed.private.log').open('w') as log:
  subprocess.run([str(a.baseline_binaries/'migrate'),'up'],env=env,check=True,stdout=log,stderr=log);subprocess.run([str(a.baseline_binaries/'seed'),'-org','r1','-email','admin@r1.invalid','-superadmin','-confidential'],env=env,check=True,stdout=log,stderr=log)
 snapshot=sql("SELECT md5(jsonb_build_object('orgs',(SELECT jsonb_agg(to_jsonb(t)) FROM identity.organizations t),'users',(SELECT jsonb_agg(to_jsonb(t)) FROM identity.users t),'clients',(SELECT jsonb_agg(to_jsonb(t)) FROM identity.oidc_clients t))::text)")
 with (root/'upgrade.private.log').open('w') as log:subprocess.run([str(a.binaries/'migrate'),'up'],env=env,check=True,stdout=log,stderr=log)
 assert snapshot==sql("SELECT md5(jsonb_build_object('orgs',(SELECT jsonb_agg(to_jsonb(t)) FROM identity.organizations t),'users',(SELECT jsonb_agg(to_jsonb(t)) FROM identity.users t),'clients',(SELECT jsonb_agg(to_jsonb(t)) FROM identity.oidc_clients t))::text)")
 assert sql("select version||':'||dirty from public.schema_migrations")=='195:false'
 assert sql("select count(*) from identity.organizations")=='1'
 sql("CREATE ROLE r1_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE; GRANT USAGE ON SCHEMA identity,sessions,audit,public TO r1_runtime; GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA identity,sessions,audit,public TO r1_runtime; GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA identity,sessions,audit,public TO r1_runtime;")
 now=dt.datetime.now(dt.timezone.utc);webkey=ec.generate_private_key(ec.SECP256R1());subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'R1 test web CA')]);webca=x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(webkey.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=1)).not_valid_after(now+dt.timedelta(hours=6)).add_extension(x509.BasicConstraints(ca=True,path_length=0),True).sign(webkey,hashes.SHA256())
 tlskey=ec.generate_private_key(ec.SECP256R1());tlscert=x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,host)])).issuer_name(subject).public_key(tlskey.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=1)).not_valid_after(now+dt.timedelta(hours=5)).add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]+[x509.IPAddress(ipaddress.ip_address(x)) for x in ips]),False).add_extension(x509.BasicConstraints(ca=False,path_length=None),True).add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),False).sign(webkey,hashes.SHA256())
 oauthkey=rsa.generate_private_key(public_exponent=65537,key_size=3072)
 for name,data in [('web-ca.pem',webca.public_bytes(serialization.Encoding.PEM)),('server.crt',tlscert.public_bytes(serialization.Encoding.PEM)),('server.key',tlskey.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())),('oauth.key',oauthkey.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))]:write(root/name,data)
 service='[Unit]\nDescription=Disposable public R1 Clavex\nAfter=network-online.target\n[Service]\nUser=nobody\nGroup=nogroup\nWorkingDirectory=/var/lib/clavex\nEnvironment=CLAVEX_RUN_MIGRATIONS=false\nExecStart=/opt/clavex --config /config/config.json\nRestart=no\nNoNewPrivileges=yes\n'
 write(root/'clavex-r1.service',service)
 for name in names:
  vm(name,'mkdir','-p','/config','/var/lib/clavex');vm(name,'chown','nobody:nogroup','/config','/var/lib/clavex');vm(name,'chmod','700','/config');push(name,a.binaries/'clavex','/opt/clavex');vm(name,'chmod','755','/opt/clavex')
  for file in ['server.crt','server.key','oauth.key']:push(name,root/file,'/config/'+file);vm(name,'chown','nobody:nogroup','/config/'+file)
  cfg={'http':{'addr':':8443','base_domain':host,'tls_cert_file':'/config/server.crt','tls_key_file':'/config/server.key'},'database':{'mode':'external','dsn':f'postgres://r1_runtime@{bridge}:15432/r1_accept?sslmode=disable'},'redis':{'addr':f'{bridge}:16379'},'auth':{'admin_secret':secret,'issuer_base':base,'signing_key_file':'/config/oauth.key','access_token_ttl':300,'refresh_token_ttl':3600},'usage_reporting':{'enabled':False},'shield':{'threat_feed':{'enabled':False}}};configs.append(cfg);write(root/'config.json',json.dumps(cfg));push(name,root/'config.json','/config/config.json');vm(name,'chown','nobody:nogroup','/config/config.json');push(name,root/'clavex-r1.service','/etc/systemd/system/clavex-r1.service');vm(name,'systemctl','daemon-reload')
 for n in [0,1]:start(n)
 # No external connectivity is needed by the two isolated server guests now.
 subprocess.run(['lxc','network','set',network,'ipv4.nat=false','--project','default'],check=True,stdout=subprocess.DEVNULL)
 admin=Client();login=admin.json('/api/v1/auth/login',{'org_slug':'r1','email':'admin@r1.invalid','password':password});org=login['org_id'];assert 'token'not in login
 admin.json('/api/v1/organizations/'+org+'/clients')
 for n in [0,1]:
  state=admin.json('/api/v1/superadmin/license',replica=n);assert state['tier']=='community' and state['org_limit']==1 and state['current_org_count']==1 and not state['auth_blocked']
 summary['community_no_license_one_org']=True
 # Existing seed CC behavior is retained; no automatic grant migration.
 text=(root/'seed.private.log').read_text();legacy_id=re.search(r'client_id\s*:\s*(\S+)',text).group(1);legacy_secret=re.search(r'client_secret\s*:\s*(\S+)',text).group(1)
 legacy=admin.json('/r1/token',{'grant_type':'client_credentials','client_id':legacy_id,'client_secret':legacy_secret,'scope':'openid'},form=True);verify(admin,legacy,legacy_id)
 def register(method,**extra):return admin.json('/r1/register',{'client_name':'R1 '+method,'redirect_uris':['https://rp.invalid/cb'],'grant_types':['client_credentials'],'scope':'openid','token_endpoint_auth_method':method,**extra},expected=201)
 registered_jwt=register('spiffe_jwt',spiffe_id=identity);registered_x509=register('spiffe_x509',spiffe_id=identity);jwtcid=registered_jwt['client_id'];x509cid=registered_x509['client_id'];assert all('client_secret'not in x for x in [registered_jwt,registered_x509])
 for item in [registered_jwt,registered_x509]:assert item['spiffe_id']==identity and item['scope']=='openid'
 cert=credential(a.current);nextcert=credential(a.next);plain=Client();current_tls=Client(cert);next_tls=Client(nextcert)
 def request(method,n=0,token=None,client=None,who=None,scope='openid',grant='client_credentials',headers=None,slug='r1'):
  form={'grant_type':grant,'client_id':client or (jwtcid if method=='spiffe_jwt' else x509cid),'scope':scope}
  if method=='spiffe_jwt':form.update(client_assertion_type='urn:ietf:params:oauth:client-assertion-type:jwt-spiffe',client_assertion=token or fetch(a.current))
  actor=who or (plain if method=='spiffe_jwt' else current_tls);status,_,body=actor.request('/'+slug+'/token',form,form=True,replica=n,headers=headers,cookies=False);return status,json.loads(body)
 def deny(*args,**kwargs):
  before=counts();status,data=request(*args,**kwargs);assert status in (400,401,403,503) and 'access_token'not in data;assert before==counts();return status
 for n in [0,1]:
  deny('spiffe_jwt',n);deny('spiffe_x509',n);metadata=plain.json('/r1/.well-known/openid-configuration',replica=n);assert not any(m.startswith('spiffe_') for m in metadata['token_endpoint_auth_methods_supported'])
 policy={'version':2,'revision':str(uuid.uuid4()),'issued_at':now.isoformat(),'expires_at':(now+dt.timedelta(hours=1)).isoformat(),'max_remaining_seconds':300,'replay_profile':'bearer','authorities':[{'id':'r1-spire','trust_domain':ready['trust_domain'],'bundle':{'keys':bundle(a.current)}}],'bindings':[{'organization_id':org,'client_id':cid,'spiffe_id':identity,'authority_id':'r1-spire','enabled':True,'authentication_methods':[method]} for cid,method in [(jwtcid,'spiffe_jwt'),(x509cid,'spiffe_x509')]]}
 install(policy)
 raw=fetch(a.current)
 for n in [0,1]:
  metadata=plain.json('/r1/.well-known/openid-configuration',replica=n);assert metadata['issuer']==issuer and metadata['token_endpoint']==issuer+'/token';assert {'spiffe_jwt','spiffe_x509'}<=set(metadata['token_endpoint_auth_methods_supported'])
  for method in ['spiffe_jwt','spiffe_x509']:
   status,data=request(method,n,token=raw);assert status==200;verify(plain,data,jwtcid if method=='spiffe_jwt' else x509cid,n)
   deny(method,n,client='unknown');deny(method,n,scope='admin');deny(method,n,scope='openid admin');deny(method,n,slug='wrong-tenant');deny(method,n,grant='urn:ietf:params:oauth:grant-type:token-exchange')
  deny('spiffe_jwt',n,token=fetch(a.current,issuer+'/token'));deny('spiffe_jwt',n,client=x509cid)
  deny('spiffe_x509',n,who=plain,headers={'X-Client-Cert':base64.b64encode(cert[0].read_bytes()).decode(),'X-Forwarded-Client-Cert':identity,'X-SPIFFE-ID':identity})
  before=counts();status,_,_=current_tls.request('/api/v1/organizations/'+org+'/clients',replica=n,cookies=False);assert status==401 and counts()==before
  status,_,_=plain.request('/api/v1/organizations/'+org+'/clients',replica=n,headers={'Authorization':'Bearer '+raw},cookies=False);assert status==401
 # Reusing/copying the same genuine bearer SVID remains possible; no jti one-shot claim.
 status,data=request('spiffe_jwt',token=raw,who=Client());assert status==200;verify(plain,data,jwtcid)
 summary.update(genuine_jwt_bearer_reuse_and_theft_limitation=True,genuine_x509_tls_possession=True,independent_token_verification='Python cryptography PS256 over HTTPS JWKS; issuer/sub/aud/expiry; no cnf/act/agent/roles',default_disabled=True,wrong_tenant_client_scope_grant_and_forwarding_denied=True)
 # Client persistence and current policy survive an actual public process restart.
 start(0);assert request('spiffe_jwt',0)[0]==200 and request('spiffe_x509',0)[0]==200
 # Same-domain distinct genuine issuers: explicit bundle overlap, stale replica, retirement.
 oldkeys=bundle(a.current);newkeys=bundle(a.next);assert oldkeys!=newkeys;policy['authorities'][0]['bundle']['keys']=oldkeys+newkeys
 install(policy,replicas=(0,));assert request('spiffe_jwt',0)[0]==200;deny('spiffe_jwt',1);deny('spiffe_x509',1)
 install(policy)
 for n in [0,1]:
  for method,who,token in [('spiffe_jwt',plain,fetch(a.next)),('spiffe_x509',next_tls,None)]:
   status,data=request(method,n,who=who,token=token);assert status==200;verify(plain,data,jwtcid if method=='spiffe_jwt' else x509cid,n)
 policy['authorities'][0]['bundle']['keys']=newkeys;install(policy)
 for n in [0,1]:
  deny('spiffe_jwt',n);deny('spiffe_x509',n);assert request('spiffe_jwt',n,token=fetch(a.next))[0]==200 and request('spiffe_x509',n,who=next_tls)[0]==200
 vm(names[0],'rm','/config/policy.json');deny('spiffe_jwt',0,token=fetch(a.next));deny('spiffe_x509',0,who=next_tls);push(names[0],root/'policy.json','/config/policy.json');vm(names[0],'chown','nobody:nogroup','/config/policy.json');assert request('spiffe_x509',0,who=next_tls)[0]==200
 sql("UPDATE identity.oidc_clients SET is_active=false WHERE client_id IN ('"+jwtcid+"','"+x509cid+"')")
 for n in [0,1]:deny('spiffe_jwt',n,token=fetch(a.next));deny('spiffe_x509',n,who=next_tls)
 sql("UPDATE identity.oidc_clients SET is_active=true WHERE client_id IN ('"+jwtcid+"','"+x509cid+"')")
 for binding in policy['bindings']:binding['enabled']=False
 install(policy)
 for n in [0,1]:deny('spiffe_jwt',n,token=fetch(a.next));deny('spiffe_x509',n,who=next_tls)
 for binding in policy['bindings']:binding['enabled']=True
 install(policy)
 # Ordinary private_key_jwt uses its registered JWKS and replay contract, unchanged.
 pk=ec.generate_private_key(ec.SECP256R1());numbers=pk.public_key().public_numbers();jwk={'kty':'EC','crv':'P-256','kid':'r1-client','x':b64(numbers.x.to_bytes(32,'big')),'y':b64(numbers.y.to_bytes(32,'big'))}
 standard=register('private_key_jwt',jwks={'keys':[jwk]});standardid=standard['client_id']
 assertion=signed(pk,{'iss':standardid,'sub':standardid,'aud':issuer,'iat':int(time.time()),'exp':int(time.time())+60,'jti':str(uuid.uuid4())})
 form={'grant_type':'client_credentials','client_id':standardid,'client_assertion_type':'urn:ietf:params:oauth:client-assertion-type:jwt-bearer','client_assertion':assertion,'scope':'openid'}
 standard_token=plain.json('/r1/token',form,form=True);verify(plain,standard_token,standardid);status,_,body=plain.request('/r1/token',form,form=True);assert status!=200 and 'access_token'not in json.loads(body)
 # Real API-key permissions remain separate from SVID authentication.
 key=admin.json('/api/v1/organizations/'+org+'/api-keys',{'name':'R1 scoped read','scope':'read-only','permissions':['clients:read']},expected=201)['key']
 assert plain.request('/api/v1/organizations/'+org+'/clients',headers={'X-API-Key':key},cookies=False)[0]==200
 status,_,_=plain.request('/api/v1/organizations/'+org+'/clients',{'name':'forbidden'},headers={'X-API-Key':key},cookies=False);assert status==403
 # Existing invalid-license behavior: no verifier bypass, state remains Community.
 before=admin.json('/api/v1/superadmin/license');assert admin.request('/api/v1/superadmin/license',{'token':'invalid.not-a-license.value'},method='PUT')[0]==422;assert admin.json('/api/v1/superadmin/license')['tier']=='community'
 pids=[vm(name,'systemctl','show','clavex-r1.service','--property','MainPID','--value') for name in names];assert all(int(x)>0 for x in pids)
 binary_hash=hashlib.sha256((a.binaries/'clavex').read_bytes()).hexdigest();assert all(vm(name,'sha256sum','/opt/clavex').split()[0]==binary_hash for name in names)
 summary.update(result='PASS',public_module='github.com/clavex-eu/clavex',public_application_revision=a.revision,public_binary_sha256=binary_hash,spire_version='1.16.0',genuine_Workload_API=True,two_independent_VMs=True,VM_main_pids=pids,VM_images=[v.get('config',{}).get('volatile.base_image') for v in instances],VM_NAT_disabled_after_bootstrap=True,populated_public_v2_to_candidate_195_no_data_change=True,schema='195:false',explicit_DCR_SPIFFE_metadata_and_scope=True,operator_process_file_tenant_binding=True,restart_persistence=True,root_and_JWT_key_overlap_retirement=True,stale_replica_denied=True,missing_material_denied=True,disabled_client_and_binding_denied=True,ordinary_private_key_jwt_and_replay=True,management_cookie_and_scoped_API_key=True,invalid_license_422_and_community_unchanged=True,license_signer_or_key_used=False,replica_requests=hits,limits=['same physical host','static operator rollout, not automatic SPIRE CA rotation','no private schema202/WIT/governed delegation/VM recovery certification','code/PKCE/refresh/RFC8705 additional regression evidence recorded separately'])
 a.evidence.write_text(json.dumps(summary,indent=2)+'\n');print('Public two-VM genuine SPIRE acceptance PASS; no credentials exported',flush=True)
finally:
 if summary['result']!='PASS':a.evidence.write_text(json.dumps(summary,indent=2)+'\n')
 for relay in relays:relay.shutdown();relay.server_close()
