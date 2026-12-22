'use strict';
const $ = id=>document.getElementById(id);
let admin='',selected='', generation=0, shown='';
const status=(text,err=false)=>{$('status').textContent=text;$('status').dataset.kind=err?'error':'';};
function showLink(url){shown=url;$('link').value=url;$('link').type='password';$('result').hidden=!url;}
function clear(){
  generation++;admin='';selected='';shown='';$('admin').value='';$('yaml').value='';$('name').value='';$('file').value='';
  $('manager').hidden=true;$('logout').hidden=true;$('profiles').replaceChildren();showLink('');$('selected').textContent='';$('save-update').disabled=true;
  status('已清除本次管理会话。');
}
async function request(path,method='GET',data){
  const ticket=generation;
  const options={method,headers:{Authorization:'Bearer '+admin},cache:'no-store',credentials:'omit',redirect:'error',referrerPolicy:'no-referrer'};
  if(data!==undefined){options.headers['Content-Type']='application/json';options.body=JSON.stringify(data);}
  const res=await fetch(path,options);
  if(ticket!==generation)throw Error('会话已清除');
  if(!res.ok)throw Error('请求未完成（HTTP '+res.status+'）');
  return res.json();
}
function select(p){selected=p.id;$('name').value=p.name;$('selected').textContent='已选中：'+p.name;$('save-update').disabled=false;status('可上传新 YAML 以替换该订阅。');}
function action(label,fn){const b=document.createElement('button');b.type='button';b.textContent=label;b.addEventListener('click',async()=>{if(!admin)return;b.disabled=true;try{await fn();}catch(e){status(e.message,true);}finally{b.disabled=false;}});return b;}
async function refresh(){
  const {profiles}=await request('./api/profiles');$('profiles').replaceChildren();
  for (const p of profiles){
    const li=document.createElement('li'),name=document.createElement('strong'),meta=document.createElement('small');
    name.textContent=p.name;meta.textContent='更新：'+p.updated;li.append(name,meta,document.createElement('br'));
    li.append(action('选择更新',()=>select(p)),
      action('轮换链接',async()=>{if(!confirm('轮换后旧链接不能使用，继续？'))return;const r=await request('./api/profiles/'+p.id+'/rotate','POST');showLink(r.url);status('已轮换。旧链接失效。');await refresh();}),
      action('撤销删除',async()=>{if(!confirm('删除后订阅立即不可用，继续？'))return;await request('./api/profiles/'+p.id,'DELETE');if(selected===p.id){selected='';$('selected').textContent='';$('save-update').disabled=true;}showLink('');status('已撤销。');await refresh();}));
    $('profiles').append(li);
  }
  if(!profiles.length){const li=document.createElement('li');li.textContent='暂无托管配置';$('profiles').append(li);}
}
$('login').addEventListener('click',async()=>{generation++;admin=$('admin').value.trim();$('admin').value='';if(!admin){status('请输入管理员令牌。',true);return;}try{await refresh();$('manager').hidden=false;$('logout').hidden=false;status('管理员身份已验证。');}catch(e){clear();status('登录失败。请检查管理员令牌与 HTTPS 路由。',true);}});
$('logout').addEventListener('click',clear);window.addEventListener('pagehide',clear);
$('refresh').addEventListener('click',()=>refresh().catch(e=>status(e.message,true)));
$('file').addEventListener('change',async()=>{const f=$('file').files?.[0];if(!f)return;if(f.size>1024*1024){status('文件超过 1 MiB。',true);return;}$('yaml').value=await f.text();$('file').value='';});
async function save(update){
  if(!admin)return;
  const name=$('name').value.trim(),yaml=$('yaml').value;
  if(!name||!yaml.trim()||new TextEncoder().encode(yaml).length>1024*1024){status('请输入名称和不超过 1 MiB 的 YAML。',true);return;}
  const r=await request(update?'./api/profiles/'+selected:'./api/profiles',update?'PUT':'POST',{name,yaml});
  if(update){status('已更新，原地址保持不变。');}else{showLink(r.url);status('已创建。请保存私有链接。');}
  $('yaml').value='';$('name').value='';selected='';$('selected').textContent='';$('save-update').disabled=true;await refresh();
}
$('save-new').addEventListener('click',()=>save(false).catch(e=>status(e.message,true)));
$('save-update').addEventListener('click',()=>{if(selected)save(true).catch(e=>status(e.message,true));});
$('reveal').addEventListener('click',()=>{$('link').type=$('link').type==='password'?'text':'password';});
$('copy').addEventListener('click',async()=>{if(!shown)return;try{await navigator.clipboard.writeText(shown);status('已复制。请私下保管该授权链接。');}catch{$('link').type='text';$('link').select();status('已选中链接，请手动复制。');}});
$('forget').addEventListener('click',()=>showLink(''));
