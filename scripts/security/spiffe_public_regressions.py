#!/usr/bin/env python3
"""Existing public protocol regressions on the disposable two-VM R1 lab only.
No licence signatures are minted; no production service is accessed or modified.
"""
import argparse,base64,datetime as dt,hashlib,hmac,http.client,http.cookies,json,os,re,secrets,select,socket,socketserver,ssl,subprocess,threading,time,urllib.parse,uuid
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,rsa,padding
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',required=True,type=Path);p.add_argument('--evidence',required=True,type=Path);a=p.parse_args();root=a.root.resolve();out=root/('regression-private-'+uuid.uuid4().hex);out.mkdir(mode=0o700,exist_ok=False)
project=os.environ.get('CLAVEX_TEST_LXD_PROJECT','clavex-r1')
assert project in ['clavex-r1','clavex-r1-2']
bridge=os.environ.get('CLAVEX_TEST_BRIDGE_ADDRESS','10.203.61.1')
network=os.environ.get('CLAVEX_TEST_BRIDGE_NETWORK','r1spiffebr0')
assert (bridge,network) in [('10.203.61.1','r1spiffebr0'),('10.203.62.1','r12spiffebr0')]
prefix=bridge.rsplit('.',1)[0]+'.'
def run(*args,**kwargs):return subprocess.check_output(args,text=True,**kwargs).strip()
def b64(b):return base64.urlsafe_b64encode(b).decode().rstrip('=')
def dec(s):return base64.urlsafe_b64decode(s+'='*(-len(s)%4))
def sql(q):return run('psql','-X','-h','127.0.0.1','-p','55484','-U','clavex','-d','r1_accept','-At','-v','ON_ERROR_STOP=1','-c',q)
def vm(n,*args):return run('lxc','exec','r1-'+('a'if n==0 else'b'),'--project',project,'--',*args)
def push(n,path,target):subprocess.run(['lxc','file','push',str(path),'r1-'+('a'if n==0 else'b')+target,'--project',project],check=True,stdout=subprocess.DEVNULL)
def write(path,data):path.write_bytes(data if isinstance(data,bytes)else data.encode());path.chmod(0o600)
def signed(key,claims):
 h=b64(json.dumps({'alg':'ES256','kid':'regression'},separators=(',',':')).encode());b=b64(json.dumps(claims,separators=(',',':')).encode());r,s=decode_dss_signature(key.sign((h+'.'+b).encode(),ec.ECDSA(hashes.SHA256())));return h+'.'+b+'.'+b64(r.to_bytes(32,'big')+s.to_bytes(32,'big'))
class Relay(socketserver.BaseRequestHandler):
 def handle(self):
  with socket.create_connection(self.server.target,timeout=5)as peer:
   peer.settimeout(None)
   while True:
    ready,_,_=select.select([peer,self.request],[],[],1)
    for source in ready:
     data=source.recv(65536)
     if not data:return
     (self.request if source is peer else peer).sendall(data)
class RelayServer(socketserver.ThreadingTCPServer):allow_reuse_address=True;daemon_threads=True
relays=[]
for port,target in [(15432,55484),(16379,56384)]:
 relay=RelayServer((bridge,port),Relay);relay.target=('127.0.0.1',target);threading.Thread(target=relay.serve_forever,daemon=True).start();relays.append(relay)
instances=json.loads(run('lxc','list','--project',project,'--format','json'));assert len(instances)==2 and all(v['type']=='virtual-machine'for v in instances)
ips=[]
for name in ['r1-a','r1-b']:
 v=next(v for v in instances if v['name']==name);values=[x['address'] for nic in v['state']['network'].values()for x in nic['addresses']if x['family']=='inet'and x['scope']=='global'and x['address'].startswith(prefix)];assert len(values)==1;ips.append(values[0])
host='clavex-r1.lab.invalid';issuer='https://'+host+':8443/r1'
class Conn(http.client.HTTPSConnection):
 def __init__(self,n,ctx):super().__init__(host,8443,context=ctx,timeout=30);self.n=n
 def connect(self):self.sock=self._context.wrap_socket(socket.create_connection((ips[self.n],8443),self.timeout),server_hostname=host)
class Client:
 def __init__(self,certificate=None):
  self.ctx=ssl.create_default_context(cafile=str(root/'web-ca.pem'));self.cookies={}
  if certificate:self.ctx.load_cert_chain(str(certificate[0]),str(certificate[1]))
 def request(self,path,data=None,form=False,method=None,n=0,headers=None,cookies=True):
  head=dict(headers or{});head['Host']=host+':8443'
  if cookies:
   if self.cookies:head['Cookie']='; '.join(k+'='+v for k,v in self.cookies.items())
   if'clavex_csrf'in self.cookies:head['X-CSRF-Token']=self.cookies['clavex_csrf']
  if data is not None:head['Content-Type']='application/x-www-form-urlencoded'if form else'application/json';data=urllib.parse.urlencode(data).encode()if form else json.dumps(data).encode()
  conn=Conn(n,self.ctx)
  try:
   conn.request(method or('POST'if data is not None else'GET'),path,data,head);r=conn.getresponse();body=r.read();rh=r.getheaders()
   if cookies:
    for k,v in rh:
     if k.lower()=='set-cookie':
      jar=http.cookies.SimpleCookie();jar.load(v)
      for name,item in jar.items():self.cookies[name]=item.value
   return r.status,dict((k.lower(),v)for k,v in rh),body
  finally:conn.close()
 def json(self,path,data=None,expected=200,**kwargs):
  status,_,body=self.request(path,data,**kwargs)
  if status!=expected:raise RuntimeError('HTTP '+str(status)+' expected '+str(expected)+' at '+path.split('?')[0])
  return json.loads(body)if body else None

def verify(client,data,subject=None,audience=None,n=0):
 h,c,s=data['access_token'].split('.');header=json.loads(dec(h));claims=json.loads(dec(c));jwk=next(k for k in client.json('/r1/.well-known/jwks.json',n=n)['keys']if k['kid']==header['kid']);key=rsa.RSAPublicNumbers(int.from_bytes(dec(jwk['e']),'big'),int.from_bytes(dec(jwk['n']),'big')).public_key();key.verify(dec(s),(h+'.'+c).encode(),padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=32),hashes.SHA256());assert header['alg']=='PS256'and claims['iss']==issuer and claims['exp']>time.time()
 if subject:assert claims['sub']==subject
 if audience:assert audience in claims['aud']
 return claims
versions=[json.loads(vm(n,'/opt/clavex','-version')) for n in [0,1]]
expected=os.environ.get('CLAVEX_TEST_EXPECTED_REVISION')
assert versions[0]['commit']==versions[1]['commit'] and (not expected or versions[0]['commit']==expected)
binary_hashes=[vm(n,'sha256sum','/opt/clavex').split()[0] for n in [0,1]]
assert binary_hashes[0]==binary_hashes[1]
summary={'result':'FAIL','scope':'actual public VM OAuth/management/licence regressions; no private governed-delegation port'}
summary.update(application_source=versions[0]['commit'],replica_versions=versions,replica_binary_sha256=binary_hashes)
try:
 admin=Client();text=(root/'seed.private.log').read_text();password=re.search(r'password\s*:\s*(\S+)',text,re.I).group(1);login=admin.json('/api/v1/auth/login',{'org_slug':'r1','email':'admin@r1.invalid','password':password});org=login['org_id'];admin.json('/api/v1/organizations/'+org+'/clients');assert'token'not in login
 cfg=json.loads((root/'config.json').read_text());h,c,s=admin.cookies['clavex_admin'].split('.');assert hmac.compare_digest(hmac.new(cfg['auth']['admin_secret'].encode(),(h+'.'+c).encode(),hashlib.sha256).digest(),dec(s));assert json.loads(dec(c))['org_id']==org
 summary['management_HttpOnly_session_JWT_and_same_installation_signature']=True
 def register(method,grants,**extra):return admin.json('/r1/register',{'client_name':'R1 regression '+method,'redirect_uris':['https://rp.invalid/cb'],'grant_types':grants,'scope':'openid profile','token_endpoint_auth_method':method,**extra},expected=201)
 # Use the existing admin public-client API. Baseline DCR none generates an internal
 # secret hash and cannot complete this public exchange; record separately, do not patch it.
 public=admin.json('/api/v1/organizations/'+org+'/clients',{'name':'R1 PKCE public','redirect_uris':['https://rp.invalid/cb'],'grant_types':['authorization_code','refresh_token'],'is_public':True},expected=201)['client'];cid=public['client_id'];browser=Client();verifier=secrets.token_urlsafe(48);challenge=b64(hashlib.sha256(verifier.encode()).digest());state=secrets.token_urlsafe(16)
 params={'response_type':'code','client_id':cid,'redirect_uri':'https://rp.invalid/cb','scope':'openid profile','code_challenge':challenge,'code_challenge_method':'S256','state':state,'nonce':str(uuid.uuid4())}
 status,headers,body=browser.request('/r1/authorize?'+urllib.parse.urlencode(params));assert status==200
 session=re.search(r'name="login_session_id"\s+value="([^"]+)"',body.decode()).group(1)
 status,headers,body=browser.request('/r1/authorize',{'login_session_id':session,'email':'admin@r1.invalid','password':password},form=True);assert status==302
 callback=urllib.parse.parse_qs(urllib.parse.urlsplit(headers['location']).query);assert callback['state']==[state]and'code'in callback
 form={'grant_type':'authorization_code','client_id':cid,'code':callback['code'][0],'redirect_uri':'https://rp.invalid/cb','code_verifier':verifier};tokens=browser.json('/r1/token',form,form=True);user=sql("SELECT id FROM identity.users WHERE email='admin@r1.invalid'");verify(browser,tokens,user,cid)
 refreshed=browser.json('/r1/token',{'grant_type':'refresh_token','client_id':cid,'refresh_token':tokens['refresh_token']},form=True,n=1);verify(browser,refreshed,user,cid,1)
 summary.update(actual_code_PKCE_S256=True,authorization_code_replay_denied=True,cross_replica_refresh=True)
 pk=ec.generate_private_key(ec.SECP256R1());nums=pk.public_key().public_numbers();jwk={'kty':'EC','crv':'P-256','kid':'regression','x':b64(nums.x.to_bytes(32,'big')),'y':b64(nums.y.to_bytes(32,'big'))}
 exchange=register('private_key_jwt',['client_credentials','urn:ietf:params:oauth:grant-type:token-exchange'],jwks={'keys':[jwk]});exchangeid=exchange['client_id']
 def auth():return {'client_id':exchangeid,'client_assertion_type':'urn:ietf:params:oauth:client-assertion-type:jwt-bearer','client_assertion':signed(pk,{'iss':exchangeid,'sub':exchangeid,'aud':issuer,'iat':int(time.time()),'exp':int(time.time())+60,'jti':str(uuid.uuid4())})}
 exchanged=browser.json('/r1/token',{**auth(),'grant_type':'urn:ietf:params:oauth:grant-type:token-exchange','subject_token':refreshed['access_token'],'subject_token_type':'urn:ietf:params:oauth:token-type:access_token','scope':'openid'},form=True);verify(browser,exchanged,user,exchangeid)
 summary['existing_same_org_RFC8693_exchange']=True
 # A correctly authenticated code replay intentionally recalls its refresh family; test it after refresh/exchange.
 assert browser.request('/r1/token',form,form=True)[0]!=200
 # A separate ordinary federation assertion, purpose/key source distinct from SPIFFE bundles.
 external='https://'+uuid.uuid4().hex+'.federation.r1.invalid';keys=json.dumps({'keys':[jwk]},separators=(',',':'))
 assert re.fullmatch(r'[0-9a-f-]+',org)
 sql("INSERT INTO identity.jwt_bearer_trusted_issuers(org_id,issuer,jwks,allowed_scopes,created_by)VALUES('"+org+"','"+external+"','"+keys+"',ARRAY['openid'],'r1-fixture')")
 def federated():return signed(pk,{'iss':external,'sub':user,'aud':issuer+'/token','exp':int(time.time())+60,'jti':str(uuid.uuid4())})
 fed=browser.json('/r1/token',{'grant_type':'urn:ietf:params:oauth:grant-type:jwt-bearer','client_id':exchangeid,'assertion':federated(),'scope':'openid'},form=True);verify(browser,fed,user,exchangeid)
 summary['existing_RFC7523_federation_grant']=True
 # Selected SPIFFE clients cannot ride the independently authorized federation path.
 cids=sql("SELECT client_id FROM identity.oidc_clients WHERE token_endpoint_auth_method IN('spiffe_jwt','spiffe_x509')ORDER BY client_id").splitlines();assert len(cids)==2
 for svidcid in cids:
  status,_,body=browser.request('/r1/token',{'grant_type':'urn:ietf:params:oauth:grant-type:jwt-bearer','client_id':svidcid,'assertion':federated(),'scope':'openid'},form=True);assert status==400 and json.loads(body).get('error')=='unauthorized_client'and'access_token'not in json.loads(body)
 summary['valid_federation_assertion_cannot_bypass_SPIFFE_CC_boundary']=True
 # New profiles/authority stay absent from management and commercial enforcement.
 assert admin.request('/api/v1/organizations/'+org+'/marketplace/listings',{},method='POST')[0]==402
 before=sql('SELECT count(*) FROM identity.oidc_clients')
 status,_,_=admin.request('/r1/register',{'client_name':'WIT forbidden','redirect_uris':['https://rp.invalid/cb'],'grant_types':['client_credentials'],'scope':'openid','spiffe_id':'spiffe://r1.lab.invalid/service/test','token_endpoint_auth_method':'spiffe_wit'});assert status==400 and before==sql('SELECT count(*) FROM identity.oidc_clients')
 summary.update(existing_Community_Marketplace_publish_402=True,WIT_registration_denied_no_client=True)
 # Strict RFC8705 transport is tested as its own deployment, not equated with SVID trust.
 now=dt.datetime.now(dt.timezone.utc);caKey=ec.generate_private_key(ec.SECP256R1());name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'R1 ordinary client CA')]);ca=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(caKey.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=1)).not_valid_after(now+dt.timedelta(hours=2)).add_extension(x509.BasicConstraints(ca=True,path_length=0),True).add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),True).sign(caKey,hashes.SHA256());clientKey=ec.generate_private_key(ec.SECP256R1());subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'R1 ordinary client')]);cert=x509.CertificateBuilder().subject_name(subject).issuer_name(name).public_key(clientKey.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=1)).not_valid_after(now+dt.timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=False,path_length=None),True).add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]),False).add_extension(x509.KeyUsage(True,False,False,False,False,False,False,False,False),True).sign(caKey,hashes.SHA256())
 write(out/'ordinary-ca.pem',ca.public_bytes(serialization.Encoding.PEM));write(out/'ordinary.pem',cert.public_bytes(serialization.Encoding.PEM));write(out/'ordinary.key',clientKey.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
 ordinary=register('tls_client_auth',['client_credentials'],tls_client_certificate_bound_access_tokens=True);ordinaryid=ordinary['client_id'];assert re.fullmatch(r'[A-Za-z0-9_-]+',ordinaryid)
 sql("UPDATE identity.oidc_clients SET tls_client_auth_subject_dn='CN=R1 ordinary client' WHERE client_id='"+ordinaryid+"'")
 original=dict(cfg['http']);cfg['http']['mtls_client_ca_cert_file']='/config/ordinary-ca.pem';write(out/'strict-config.json',json.dumps(cfg));push(1,out/'ordinary-ca.pem','/config/ordinary-ca.pem');push(1,out/'strict-config.json','/config/config.json');vm(1,'chown','nobody:nogroup','/config/config.json','/config/ordinary-ca.pem');vm(1,'systemctl','restart','clavex-r1.service');time.sleep(1)
 strict=Client((out/'ordinary.pem',out/'ordinary.key'))
 mtls=strict.json('/r1/token',{'grant_type':'client_credentials','client_id':ordinaryid,'scope':'openid'},form=True,n=1);claims=verify(strict,mtls,ordinaryid,ordinaryid,1);assert claims['cnf']['x5t#S256']==b64(hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).digest())
 x509cid=sql("SELECT client_id FROM identity.oidc_clients WHERE token_endpoint_auth_method='spiffe_x509'")
 status,_,body=strict.request('/r1/token',{'grant_type':'client_credentials','client_id':x509cid,'scope':'openid'},form=True,n=1);assert status==400 and'access_token'not in json.loads(body)
 cfg['http']=original;write(out/'normal-config.json',json.dumps(cfg));push(1,out/'normal-config.json','/config/config.json');vm(1,'chown','nobody:nogroup','/config/config.json');vm(1,'systemctl','restart','clavex-r1.service');time.sleep(.5)
 summary.update(ordinary_RFC8705_strict_handshake_and_certificate_bound_token=True,ordinary_trusted_TLS_certificate_not_a_SPIFFE_SVID=True,strict_transport_restored_after_test=True,result='PASS')
 a.evidence.write_text(json.dumps(summary,indent=2)+'\n');print('Actual public VM regression PASS; no protocol credentials exported')
finally:
 if summary['result']!='PASS':a.evidence.write_text(json.dumps(summary,indent=2)+'\n')
 for relay in relays:relay.shutdown();relay.server_close()
