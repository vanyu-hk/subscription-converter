// Original, dependency-pinned converter. No storage or network calls in parser/merger.
import {parseDocument, stringify} from 'yaml';

export const MAX_BYTES = 1024 * 1024;
export const MAX_NODES = 1000;
export const MAX_SOURCES = 8;
export const DEFAULT_GROUP = '节点选择';
export const DEFAULT_TEMPLATE = `mixed-port: 7890
allow-lan: false
mode: rule
log-level: warning
ipv6: true
proxies: []
proxy-groups:
  - name: 节点选择
    type: select
    proxies: []
rules:
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - MATCH,节点选择
`;
export const SAMPLE = `vless://00000000-0000-4000-8000-000000000001@demo-us.example.invalid:443?type=tcp&security=tls&sni=demo-us.example.invalid#示例-US
hysteria2://example-only-password@demo-jp.example.invalid:443?sni=demo-jp.example.invalid#示例-JP
trojan://example-only-password@demo-hk.example.invalid:443?sni=demo-hk.example.invalid#示例-HK`;

const fail = msg => { throw new Error(msg); };
const isMap = x => !!x && typeof x === 'object' && !Array.isArray(x);
const own = (x,k) => Object.prototype.hasOwnProperty.call(x,k);
const bytes = x => new TextEncoder().encode(x).length;
const asString = (v,label) => typeof v==='string' && v.length ? v : fail(label+'缺失或无效');
const asName = v => {
  const name=asString(v,'名称').trim();
  if (!name || name.length>200 || /[\x00-\x1f\x7f]/.test(name)) fail('名称含非法字符或太长');
  return name;
};
const port = v => {
  if (!/^\d+$/.test(String(v)) || +v < 1 || +v > 65535) fail('端口无效');
  return Number(v);
};
const cleanHost = v => {
  const h=asString(v,'服务器').replace(/^\[(.*)\]$/,'$1');
  if (h.length>253 || /[\s/?#@]/.test(h)) fail('服务器地址无效');
  return h;
};

function bounded(text) {
  if (typeof text!=='string' || bytes(text)>MAX_BYTES) fail('输入超过 1 MiB 限制');
  return text.trim().replace(/^\uFEFF/,'');
}
function copySafe(value, depth=0, counter={n:0}) {
  if (++counter.n>40000 || depth>30) fail('数据结构太复杂');
  if (value===null || typeof value==='boolean' || typeof value==='string') return value;
  if (typeof value==='number' && Number.isFinite(value)) return value;
  if (Array.isArray(value)) return value.map(v=>copySafe(v,depth+1,counter));
  if (!isMap(value)) fail('不支持的 YAML 数据类型');
  const result={};
  for(const [key,val] of Object.entries(value)) {
    if (['__proto__','prototype','constructor'].includes(key)) fail('不安全的字段');
    result[key]=copySafe(val,depth+1,counter);
  }
  return result;
}
export function readYaml(text) {
  try {
    const d=parseDocument(bounded(text),{schema:'core',strict:true,uniqueKeys:true});
    if (d.errors.length || d.warnings.length) fail('YAML 无效或含不支持的标签');
    return copySafe(d.toJS({maxAliasCount:0}));
  } catch { fail('YAML 格式无效、含别名/自定义标签或超过限制（未显示原文）'); }
}
function b64(value) {
  const s=value.replace(/\s/g,'').replace(/-/g,'+').replace(/_/g,'/');
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s) || s.replace(/=+$/,'').length%4===1) fail('Base64 格式无效');
  const raw=atob(s.replace(/=+$/,'').padEnd(Math.ceil(s.replace(/=+$/,'').length/4)*4,'='));
  return new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(raw,c=>c.charCodeAt(0)));
}
const unw = v => decodeURIComponent(v || '');
const truth = v => v==='1'||String(v).toLowerCase()==='true';
const attr = (o,key,v) => {if(v!==undefined&&v!==null&&v!=='') o[key]=v;};
function limitParams(q, keys) {
  for(const k of q.keys()) if(!keys.includes(k)) fail('URI 含未支持的参数，请使用客户端更新模式或原生 YAML');
  for(const k of new Set(q.keys())) if(q.getAll(k).length>1) fail('URI 参数重复');
}
function tls(p,q,required=false) {
  const security=q.get('security')||(required?'tls':'none');
  if (!['none','tls','reality'].includes(security)) fail('不支持的 TLS 模式');
  if(required && security==='none') fail('该协议需要 TLS');
  if(security!=='none') p.tls=true;
  if(q.get('sni')) p[p.type==='trojan'||p.type==='hysteria2'?'sni':'servername']=q.get('sni');
  if(q.get('fp')) p['client-fingerprint']=q.get('fp');
  if(q.get('alpn')) p.alpn=q.get('alpn').split(',').filter(Boolean);
  if(truth(q.get('allowInsecure'))||truth(q.get('insecure'))) p['skip-cert-verify']=true;
  if(security==='reality') {
    if(!q.get('pbk')) fail('REALITY 缺少公钥');
    p['reality-opts']={'public-key':q.get('pbk')};
    attr(p['reality-opts'],'short-id',q.get('sid'));
    if(q.get('spx')&&q.get('spx')!=='/') fail('不支持的 REALITY 扩展参数');
  } else if(q.get('pbk')||q.get('sid')) fail('REALITY 参数与安全模式不匹配');
}
function transport(p,q,transportType='tcp') {
  const n=transportType||'tcp';
  if(!['tcp','ws','grpc','xhttp','h2'].includes(n)) fail('URI 传输方式暂不支持');
  if(q.get('headerType') && q.get('headerType')!=='none') fail('URI HTTP 伪装需原生 YAML');
  p.network=n;
  if(n==='ws') {
    p['ws-opts']={path:q.get('path')||'/'};
    if(q.get('host')) p['ws-opts'].headers={Host:q.get('host')};
  } else if(n==='grpc') {
    p['grpc-opts']={'grpc-service-name':q.get('serviceName')||q.get('path')||''};
    if(q.get('mode') && q.get('mode')!=='gun') fail('gRPC 特殊模式需原生 YAML');
  } else if(n==='xhttp') {
    p['xhttp-opts']={path:q.get('path')||'/'};
    attr(p['xhttp-opts'],'host',q.get('host'));
    attr(p['xhttp-opts'],'mode',q.get('mode'));
    if(q.get('extra')) fail('XHTTP 扩展约定需原生 YAML');
  } else if(n==='h2') {
    p['h2-opts']={path:q.get('path')||'/'};
    if(q.get('host')) p['h2-opts'].host=q.get('host').split(',');
  } else if(q.get('host')||q.get('path')||q.get('serviceName')) fail('TCP 含未支持的传输参数');
}
const sharedParams=['security','sni','fp','alpn','allowInsecure','insecure','pbk','sid','spx','type','headerType','path','host','serviceName','mode','extra'];
function parseVmess(uri) {
  let a;try{a=JSON.parse(b64(uri.slice(8)));}catch{fail('VMess JSON/Base64 无效');}
  if(!isMap(a)) fail('VMess 输入不是映射');
  const supported=['v','ps','add','port','id','aid','scy','net','type','host','path','tls','sni','alpn','fp','allowInsecure'];
  if(Object.keys(a).some(k=>!supported.includes(k))) fail('VMess 含不支持的参数');
  if(a.type&&a.type!=='none') fail('VMess 特殊伪装需原生 YAML');
  const p={name:asName(a.ps||'VMess'),type:'vmess',server:cleanHost(a.add),port:port(a.port),uuid:asString(a.id,'UUID'),alterId:Number(a.aid||0),cipher:a.scy||'auto',udp:true};
  if(!Number.isInteger(p.alterId)||p.alterId<0) fail('VMess alterId 无效');
  const q=new URLSearchParams();
  for(const k of ['host','path','sni','alpn','fp','allowInsecure']) if(a[k]!==undefined) q.set(k,String(a[k]));
  if(a.tls && a.tls!=='tls' && a.tls!=='none') fail('VMess TLS 类型暂不支持');
  q.set('security',a.tls==='tls'?'tls':'none');
  tls(p,q);transport(p,q,a.net||'tcp');return p;
}
function parseSS(uri) {
  const hash=uri.indexOf('#');
  let body=hash>=0?uri.slice(5,hash):uri.slice(5);
  const name=asName(unw(hash>=0?uri.slice(hash+1):'')||'Shadowsocks');
  const qIndex=body.indexOf('?');
  if(qIndex>=0 && body.slice(qIndex+1)) fail('SS 插件/额外 URI 参数请使用原生 YAML');
  if(qIndex>=0) body=body.slice(0,qIndex);
  body=body.replace(/\/$/,'');
  if(!body.includes('@')) body=b64(unw(body));
  const split=body.lastIndexOf('@');
  if(split<0) fail('SS URI 无效');
  let user=unw(body.slice(0,split));
  if(!user.includes(':')) user=b64(user);
  const sep=user.indexOf(':');
  if(sep<1||sep===user.length-1) fail('SS 加密方法或密码缺失');
  const url=new URL('ss://'+body.slice(split+1));
  return {name,type:'ss',server:cleanHost(url.hostname),port:port(url.port),cipher:user.slice(0,sep),password:user.slice(sep+1),udp:true};
}
export function parseURI(uri) {
  const scheme=uri.slice(0,uri.indexOf('://')).toLowerCase();
  if(scheme==='vmess')return parseVmess(uri);
  if(scheme==='ss')return parseSS(uri);
  if(!['vless','trojan','hy2','hysteria2'].includes(scheme)) fail('暂不支持该 URI 协议');
  let u;try{u=new URL(uri);}catch{fail('节点 URI 无效');}
  if(u.pathname && u.pathname!=='/') fail('节点 URI 含不支持的路径');
  const q=u.searchParams, type=scheme==='hy2'?'hysteria2':scheme;
  const p={name:asName(unw(u.hash.slice(1))||type),type,server:cleanHost(u.hostname),port:port(u.port),udp:true};
  if(type==='hysteria2') {
    limitParams(q,['sni','insecure','allowInsecure','obfs','obfs-password','alpn']);
    p.password=asString(unw(u.username)+(u.password?':'+unw(u.password):''),'HY2 密码');
    attr(p,'sni',q.get('sni'));
    if(truth(q.get('insecure'))||truth(q.get('allowInsecure')))p['skip-cert-verify']=true;
    if(q.get('alpn'))p.alpn=q.get('alpn').split(',').filter(Boolean);
    if(q.get('obfs')) {p.obfs=q.get('obfs');p['obfs-password']=asString(q.get('obfs-password'),'混淆密码');}
    return p;
  }
  if(u.password) fail('该 URI 的凭据格式需使用原生 YAML');
  if(type==='vless') {
    limitParams(q,[...sharedParams,'encryption','flow']);
    p.uuid=asString(unw(u.username),'UUID');
    if(q.get('encryption')&&q.get('encryption')!=='none') fail('VLESS 加密扩展需原生 YAML');
    attr(p,'flow',q.get('flow'));tls(p,q);transport(p,q,q.get('type')||'tcp');
  } else {
    limitParams(q,sharedParams);
    p.password=asString(unw(u.username),'Trojan 密码');tls(p,q,true);transport(p,q,q.get('type')||'tcp');
    delete p.tls; // Trojan performs TLS inherently.
  }
  return p;
}
const nodeTypes=new Set(['ss','ssr','vmess','vless','trojan','hysteria','hysteria2','tuic','socks5','http','wireguard','ssh','snell','anytls','mieru','shadowquic','sudoku','masque','trusttunnel','openvpn']);
function validateNode(value) {
  const p=copySafe(value);
  if(!isMap(p)||!nodeTypes.has(p.type)) fail('原生节点类型暂不支持');
  if(p['dialer-proxy']) fail('链式节点依赖其他节点或策略组，静态合并请使用原生模板');
  p.name=asName(p.name);p.server=cleanHost(p.server);p.port=port(p.port);
  return p;
}
export function parseSource(text) {
  const original=bounded(text);if(!original)fail('未提供订阅内容');
  let src=original,format='URI';
  if(!src.includes('://')&&!/^[-\s]*proxies\s*:/m.test(src)&&!src.includes('\n')&&/^[A-Za-z0-9+/_=-]+$/.test(src)) {
    try{src=bounded(b64(src));format='Base64';}catch{fail('无法识别订阅内容');}
  } else if(!src.includes('://')&&/^[A-Za-z0-9+/_=\s-]+$/.test(src)) {
    try{const decoded=bounded(b64(src));if(decoded.includes('://')||decoded.includes('proxies:')){src=decoded;format='Base64';}}catch{}
  }
  const rows=src.split(/\r?\n/).map(x=>x.trim()).filter(x=>x&&!x.startsWith('#'));
  let candidates;
  if(rows.length && rows.every(x=>/^[a-z][a-z0-9+.-]*:\/\//i.test(x))) {
    candidates=rows.map(x=>()=>parseURI(x));
  } else {
    const y=readYaml(src);
    if(!isMap(y)||!Array.isArray(y.proxies)) fail('不是包含 proxies 数组的 Mihomo YAML 或可识别节点列表');
    format='YAML';candidates=y.proxies.map(x=>()=>validateNode(x));
  }
  if(candidates.length>MAX_NODES)fail('单个订阅节点数超过 1000');
  const nodes=[],issues=[];
  candidates.forEach((make,index)=>{
    try{nodes.push(validateNode(make()));}
    catch{issues.push(`第 ${index+1} 个节点无法无损转换（格式或参数不支持）`);}
  });
  return {format,nodes,issues};
}
export function validateUrl(raw) {
  let url;try{url=new URL(raw.trim());}catch{fail('请输入有效 HTTPS 订阅链接');}
  if(url.protocol!=='https:'||url.username||url.password||url.hash)fail('只接受无用户名密码和片段的 HTTPS 链接');
  if(url.href.length>8192)fail('链接太长');
  return url.href;
}
export function urlList(text) {
  const urls=[...new Set(text.split(/\r?\n/).map(x=>x.trim()).filter(Boolean).map(validateUrl))];
  if(urls.length>MAX_SOURCES)fail('每次最多 8 个订阅源');
  return urls;
}
const RESERVED=new Set(['DIRECT','REJECT','REJECT-DROP','PASS','COMPATIBLE','GLOBAL']);
function templateTarget(text,groupName) {
  const t=readYaml(text);
  if(!isMap(t)||!Array.isArray(t['proxy-groups'])||!Array.isArray(t.rules)) fail('模板必须含 proxy-groups 与 rules 数组');
  t.proxies??=[];
  if(!Array.isArray(t.proxies))fail('模板 proxies 必须为数组');
  if(t['proxy-providers']!==undefined&&!isMap(t['proxy-providers']))fail('模板 proxy-providers 必须为映射');
  const names=new Set(RESERVED), groups=t['proxy-groups'];
  for(const entry of [...t.proxies,...groups]) {
    if(!isMap(entry))fail('模板节点或策略组格式错误');
    const name=asName(entry.name);
    if(names.has(name))fail('模板节点、策略组或内置名称重复');
    names.add(name);
  }
  const target=groups.find(e=>e.name===groupName);
  if(!target)fail('模板没有指定的策略组，请核对名称');
  if(!['select','url-test','fallback','load-balance'].includes(target.type))fail('目标策略组类型不支持追加');
  for(const key of ['proxies','use'])if(target[key]!==undefined&&!Array.isArray(target[key]))fail('目标策略组的代理/订阅引用必须为数组');
  return {t,target,names};
}
function terms(text) {
  const list=text.split(/[,，\n]/).map(x=>x.trim()).filter(Boolean);
  if(list.length>30||list.some(x=>x.length>100))fail('筛选词太多或太长');
  return list;
}
function escapedRE(value) {return value.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');}
function filterPattern(text){const a=terms(text);return a.length?'(?i)('+a.map(escapedRE).join('|')+')':null;}
function keepName(name,include,exclude){
  const n=name.toLowerCase(),i=terms(include).map(x=>x.toLowerCase()),e=terms(exclude).map(x=>x.toLowerCase());
  return (!i.length||i.some(x=>n.includes(x)))&&!e.some(x=>n.includes(x));
}
function safeOutput(t) {
  // User's trusted base template is kept, not provider-side global configuration.
  return stringify(t,{lineWidth:0,aliasDuplicateObjects:false});
}
export function buildProvider({urls,template,groupName=DEFAULT_GROUP,include='',exclude='',interval=3600}) {
  if(!urls.length||urls.length>MAX_SOURCES) fail('请提供 1 至 8 个订阅链接');
  const {t,target}=templateTarget(template,groupName);
  const seconds=Number(interval);
  if(!Number.isInteger(seconds)||seconds<900||seconds>604800)fail('更新间隔应在 900–604800 秒');
  t['proxy-providers']??={}; target.use??=[];
  const used=new Set(Object.keys(t['proxy-providers']));
  let n=1;
  for(const raw of new Set(urls.map(validateUrl))) {
    let name;do{name='Vanyu-'+n++;}while(used.has(name));
    used.add(name);
    const p={type:'http',url:raw,interval:seconds,path:'./providers/'+name+'.yaml','size-limit':MAX_BYTES};
    attr(p,'filter',filterPattern(include));attr(p,'exclude-filter',filterPattern(exclude));
    t['proxy-providers'][name]=p;target.use.push(name);
  }
  return {yaml:safeOutput(t),count:new Set(urls).size};
}
const canonical=(x)=>{
  if(Array.isArray(x))return x.map(canonical);
  if(isMap(x))return Object.fromEntries(Object.keys(x).sort().map(k=>[k,canonical(x[k])]));
  return x;
};
function identity(node){const {name,...rest}=node;return JSON.stringify(canonical(rest));}
export function buildSnapshot({sources,template,groupName=DEFAULT_GROUP,include='',exclude='',allowPartial=false}) {
  const {t,target,names}=templateTarget(template,groupName), issues=[];
  const all=sources.map(parseSource);
  let total=0,matched=0,duplicates=0;
  const seen=new Set(t.proxies.map(identity)),added=[];
  all.forEach((source,i)=>{
    issues.push(...source.issues.slice(0,40).map(s=>`来源 ${i+1}：${s}`));
    total+=source.nodes.length+source.issues.length;
    if(total>MAX_NODES)fail('全部来源的节点总数超过 1000');
    for(const node of source.nodes) {
      if(!keepName(node.name,include,exclude))continue;
      matched++;
      let id=identity(node);
      if(seen.has(id)){duplicates++;continue;}
      seen.add(id);
      let name=node.name, suffix=2;
      while(names.has(name))name=node.name+' ('+suffix+++')';
      names.add(name);node.name=name;added.push(node);
    }
  });
  if(issues.length&&!allowPartial)fail(`有不支持或无效节点（示例：${issues[0]}），未生成。可改用客户端更新模式，或明确允许部分导出。`);
  if(!added.length)fail('没有新增节点（全部重复、筛选排除或不支持）');
  target.proxies??=[];t.proxies.push(...added);target.proxies.push(...added.map(n=>n.name));
  return {yaml:safeOutput(t),count:added.length,total,matched,duplicates,issues,insecure:added.filter(n=>n['skip-cert-verify']===true).length};
}
export async function fetchDirect(raw,{fetcher=fetch,timeoutMs=12000}={}) {
  const url=validateUrl(raw),ctl=new AbortController(),timer=setTimeout(()=>ctl.abort(),timeoutMs);
  let reader;
  try {
    const response=await fetcher(url,{method:'GET',mode:'cors',credentials:'omit',redirect:'error',referrerPolicy:'no-referrer',cache:'no-store',signal:ctl.signal});
    if(!response.ok)fail('来源 HTTP 请求失败');
    if(Number(response.headers.get('Content-Length'))>MAX_BYTES)fail('来源超过 1 MiB');
    if(!response.body)fail('来源为空');
    reader=response.body.getReader();let size=0;const chunks=[];
    for(;;){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>MAX_BYTES)fail('来源超过 1 MiB');chunks.push(value);}
    const buffer=new Uint8Array(size);let offset=0;for(const c of chunks){buffer.set(c,offset);offset+=c.length;}
    return new TextDecoder('utf-8',{fatal:true}).decode(buffer);
  } catch {fail('浏览器无法直接读取订阅（跨域、重定向、超时、格式或大小限制）。请选择客户端自动更新，或下载原订阅后导入。');}
  finally {clearTimeout(timer);if(reader)try{await reader.cancel();}catch{}}
}
