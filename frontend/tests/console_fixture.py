"""Synthetic UI-only API fixture. Never points to a live Clavex installation.
OpenAPI supplies response shapes; overrides model UI state, not backend acceptance.
"""
import json,re,time
from pathlib import Path
from urllib.parse import urlsplit
ROOT=Path(__file__).resolve().parents[2]
ORG='11111111-1111-4111-8111-111111111111'
USER='22222222-2222-4222-8222-222222222222'
RESOURCE='33333333-3333-4333-8333-333333333333'
SOURCE_SCHEMAS=json.loads((ROOT/'frontend/tests/ui-response-schemas.json').read_text()) if (ROOT/'frontend/tests/ui-response-schemas.json').exists() else []
SPEC=json.loads((ROOT/'internal/handler/spec/openapi.json').read_text())
def fill(schema,mode='empty',key='',depth=0,seen=()):
 if not isinstance(schema,dict) or depth>7:return None
 if '$ref' in schema:
  ref=schema['$ref']
  if ref in seen:return None
  obj=SPEC
  for part in ref.removeprefix('#/').split('/'):obj=obj.get(part,{})
  return fill(obj,mode,key,depth+1,seen+(ref,))
 if 'allOf' in schema:
  out={}
  for sub in schema['allOf']:
   value=fill(sub,mode,key,depth+1,seen)
   if isinstance(value,dict):out.update(value)
  return out
 for union in ['anyOf','oneOf']:
  if union in schema:return fill(next((s for s in schema[union] if s.get('type')!='null'),{}),mode,key,depth+1,seen)
 typ=schema.get('type');typ=next((x for x in typ if x!='null'),'null') if isinstance(typ,list) else typ
 if key in ['wallet_federation']:return None
 if typ=='object' or 'properties' in schema:
  return {k:fill(v,mode,k,depth+1,seen) for k,v in schema.get('properties',{}).items()}
 if typ=='array':return [] if mode=='empty' else [fill(schema.get('items',{}),mode,key,depth+1,seen)]
 if typ=='boolean':return mode=='populated' and key not in ['revoked','is_revoked','is_expired','dirty']
 if typ in ['number','integer']:return 1 if mode=='populated' else 0
 if typ=='null':return None
 if 'enum' in schema:return schema['enum'][0]
 if key in ['id','user_id']:return USER
 if key in ['org_id','organization_id']:return ORG
 if key.endswith('_id'):return RESOURCE
 if schema.get('format')=='uuid':return RESOURCE
 if schema.get('format')=='date-time' or key in ['hour','day','timestamp','time','not_before','not_after','valid_from','valid_to','last_rotation','window_start','window_end'] or key.endswith(('_at','_until','_since','period_start','period_end')):return '2030-01-01T00:00:00Z'
 if key in ['primary_color','background_color','text_color']:return {'primary_color':'#0F6E56','background_color':'#F0FAF6','text_color':'#1A2332'}[key]
 if schema.get('format') in ['uri','url'] or key.endswith(('_url','_uri')) or key in ['entity_id','issuer']:return 'https://provider.example.invalid'
 if key=='acs':return 'https://identity.example.invalid/swedenconnect/callback'
 if key=='key_kind':return 'oidc'
 if key=='email':return 'operator@example.invalid'
 if key=='slug':return 'sandbox'
 if key in ['name','display_name','first_name']:return 'Synthetic example'
 if 'secret' in key or 'token' in key or 'private_key' in key:return None
 if key in ['description','message','detail']:return 'Synthetic UI fixture; no real user or credential data.'
 return 'example'

class Fixture:
 def __init__(self,mode='empty',tier='enterprise',failure=None):self.mode=mode;self.tier=tier;self.failure=failure;self.requests=[];self.unknown=[];self.created={};self.permissions=['users:read','users:write','security:read','security:write','clients:read','clients:write']
 def auth(self,context,superadmin=True):
  # Only the existing non-secret UI presence state is seeded. No real session,
  # password or credential is created; all API traffic is intercepted below.
  state={'authenticated':True,'orgId':ORG,'orgSlug':'sandbox','email':'operator@example.invalid','isAdmin':True,'isSuperAdmin':superadmin}
  context.add_init_script('localStorage.setItem("clavex-auth",'+json.dumps(json.dumps({'state':state,'version':0}))+');')
 def route(self,route):
  request=route.request;path=urlsplit(request.url).path;method=request.method.upper();self.requests.append({'method':method,'path':path})
  if self.failure:
   route.fulfill(status=self.failure,json={'error':'fixture_failure','message':'Synthetic access or service failure'});return
  if method not in ['GET','HEAD']:
   if method=='DELETE':route.fulfill(status=204);return
   data=json.loads(request.post_data or '{}');result={'id':RESOURCE,**data,'created_at':'2030-01-01T00:00:00Z'}
   if any(x in path for x in ['/api-keys','/agent-tokens']):result.update({'token':'SYNTHETIC-ONE-TIME-NOT-A-CREDENTIAL','api_key':'SYNTHETIC-ONE-TIME-NOT-A-CREDENTIAL','key':'SYNTHETIC-ONE-TIME-NOT-A-CREDENTIAL'})
   if '/service-accounts' in path:result.update({'client_id':'synthetic-client','client_secret':'SYNTHETIC-ONE-TIME-NOT-A-CREDENTIAL','is_active':True})
   self.created[path]={k:v for k,v in result.items() if k not in ['client_secret','token','key','api_key','access_token']};route.fulfill(status=201 if method=='POST' else 200,json=result);return
  # Source-specific adapters for runtime APIs with opaque OpenAPI responses.
  # ListIssued returns models.IssuedCredential (handler/oid4vci.go), not the
  # offer-oriented interface used by another UI consumer of this same route.
  if path.endswith('/oid4vci/issued'):
   route.fulfill(json=[] if self.mode=='empty' else [{'id':RESOURCE,'org_id':ORG,'user_id':USER,'vct':'urn:example:synthetic','sd_jwt_hash':'synthetic-public-hash','issued_at':'2030-01-01T00:00:00Z','expires_at':'2030-02-01T00:00:00Z','is_revoked':False,'is_suspended':False,'presentation_count':0}]);return
  if path.endswith('/identity-providers/enterprise-saml') or path.endswith('/identity-providers/saml'):route.fulfill(json=[]);return
  if path.endswith('/identity-providers/sweden-connect/enrollments'):route.fulfill(json={'enrollments':[],'bindings':[],'audit':[]});return
  if path.endswith('/ssf/stream'):
   if self.mode=='empty':route.fulfill(status=404,json={'message':'No stream configured'});return
   route.fulfill(json={'id':RESOURCE,'delivery_method':'poll','description':'Synthetic stream','status':'enabled','event_types':['https://schemas.openid.net/secevent/caep/event-type/session-revoked']});return
  if path=='/api/v1/organizations':route.fulfill(json={'items':[{'id':ORG,'slug':'sandbox','name':'Synthetic organization','is_active':True}],'total':1});return
  if path==f'/api/v1/organizations/{ORG}':route.fulfill(json={'id':ORG,'slug':'sandbox','name':'Synthetic organization','is_active':True,'settings':{}});return
  if path.endswith('/openid-authority'):
   settings={'authority_hints':[],'trust_anchors':[],'required_op_trust_marks':[],'required_rp_trust_marks':[],'resolve_subjects':[],'wallet_federation':None}
   route.fulfill(json={'authority':{'platform_revision':1,'tenant_revision':1,'platform':settings,'tenant':settings},'bootstrap_preview':settings,'shared_anchors':[]});return
  if 'license' in path:
   route.fulfill(json={'valid':self.tier!='community','tier':self.tier,'plan':self.tier,'state':{'valid':self.tier!='community','tier':self.tier},'organization_limit':1 if self.tier=='community' else 100,'expires_at':'2030-01-01T00:00:00Z'});return
  if path.endswith('/admin-roles/permissions') or path.endswith('/permissions/catalogue') or 'permission-catalog' in path:
   route.fulfill(json=[{'token':'users:read','resource':'users','action':'read','description':'Read synthetic users'}]);return
  if path.endswith('/identity-providers'):route.fulfill(json=[]);return
  if path.endswith('/my-admin-permissions'):route.fulfill(json=self.permissions);return
  matches=[]
  for entry in SOURCE_SCHEMAS:
   pattern=entry['path'];regex='^'+re.sub(r'\{[^}]+\}',r'[^/]+',pattern)+'$'
   if re.match(regex,path):matches.append((pattern.count('{'),-len(pattern),entry['schema']))
  for pattern,ops in SPEC['paths'].items():
   if method.lower() not in ops:continue
   regex='^'+re.sub(r'\{[^}]+\}',r'[^/]+',pattern)+'$'
   if re.match(regex,path):
    op=ops[method.lower()];response=next((v for k,v in op.get('responses',{}).items() if str(k).startswith('2')),{});schema=response.get('content',{}).get('application/json',{}).get('schema',{});matches.append((pattern.count('{')+10,-len(pattern),schema))
  if not matches:self.unknown.append(path);route.fulfill(status=404,json={'message':'No fixture contract'});return
  schema=sorted(matches,key=lambda m:m[:2])[0][2];result=fill(schema,self.mode)
  if result is None:result={}
  if path.endswith('/identity-providers/sweden-connect/config'):
   result.update({'id':RESOURCE,'sql_authority':True,'enabled':True,'tombstoned':False,'revision':1,'security_epoch':1,'metadata_revision':1})
   config=result.setdefault('configuration',{})
   config.update({'entity_id':'https://identity.example.invalid/swedenconnect/metadata','acs':'https://identity.example.invalid/swedenconnect/callback','issuer':'https://upstream.example.invalid/idp','metadata_source':'https://metadata.example.invalid/idp.xml','identity_policy':'binding-only','authn_context':'http://id.elegnamnden.se/loa/1.0/loa2','sector':'http://id.elegnamnden.se/st/1.0/private-sector-sp','signing_ref':'fixture-signing-reference','encryption_ref':'fixture-encryption-reference','signing_sha256':'11'*32,'encryption_sha256':'22'*32,'ui':{}})
  if path in self.created:
   created=self.created[path];result=[created] if isinstance(result,list) else {**result,'items':[created],'total':1}
  route.fulfill(status=200,json=result)
