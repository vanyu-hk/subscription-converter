
  import {DEFAULT_TEMPLATE, DEFAULT_GROUP, SAMPLE, MAX_BYTES, buildProvider, buildSnapshot, urlList, fetchDirect} from './converter.mjs';
  const byId = (id) => document.getElementById(id);
  const urls=byId('converter-urls'), source=byId('converter-source'), template=byId('converter-template'),
    group=byId('converter-group'), interval=byId('converter-interval'), include=byId('converter-include'), exclude=byId('converter-exclude'),
    status=byId('converter-status'), result=byId('converter-result'), summary=byId('converter-summary'), output=byId('converter-output'),
    generate=byId('converter-generate'), partial=byId('converter-partial'), reveal=byId('converter-reveal');
  const rulesMode=byId('converter-rules-mode'), customRules=byId('converter-custom-rules'), ads=byId('converter-ads');
  const mode=()=>document.querySelector('[name="convert-mode"]:checked')?.value;
  const target=byId('converter-target'),hosted=location.pathname.endsWith('/convert/')&&location.protocol==='https:';
  const targetLabels={openclash:'OpenClash',verge:'Clash Verge Rev',android:'Clash Meta for Android',mihomo:'Mihomo / Clash Meta'};
  const targetTips={openclash:'OpenClash：配置管理 → 添加配置订阅。',verge:'Clash Verge Rev：订阅 → 新建 → 远程链接。',android:'Clash Meta Android：配置 → 新建 → URL。',mihomo:'Mihomo 客户端：添加远程配置（订阅 URL）。'};
  target.addEventListener('change',()=>{invalidate();say('已选择 '+targetLabels[target.value]+'，请生成配置。');});
  let latest='', generation=0;
  const say=(msg,kind='')=>{status.textContent=msg;status.dataset.kind=kind;};
  function invalidate(){
    generation++;latest='';output.value='';result.hidden=true;reveal.open=false;generate.disabled=false;
    byId('hosting-link').value='';byId('hosting-result').hidden=true;byId('hosting-fields').hidden=true;
  }
  function syncMode(){
    const snap=mode()==='snapshot';
    byId('snapshot-fields').hidden=!snap;byId('provider-hint').hidden=snap;byId('interval-field').hidden=snap;
    invalidate();say(snap?'静态快照：仅在点击生成时直接请求已填写的 HTTPS 来源。':'自动更新：生成时不会访问订阅地址。');
  }
  function syncRules(){
    const kind=rulesMode.value;
    byId('custom-rules-field').hidden=kind!=='custom';byId('ads-field').hidden=kind!=='system';
    byId('rules-mode-hint').textContent=({
      system:'默认含 OpenAI、Claude、Gemini、YouTube、Netflix、Disney+、Telegram、社交媒体、Google、GitHub、Apple、Microsoft 等独立策略组及美/日/港/台/新五个名称匹配地区组。国内直连，其余走节点；GeoSite/GeoIP 需客户端支持。',
      proxy:'仅局域网直连，其余走基础节点组；不依赖地理规则数据库。',
      custom:'输入自己的常用 Mihomo 规则列表，空白时仍使用系统默认。',
      template:'完全保留可信基础 YAML 中的规则和策略组。'
    })[kind];
    invalidate();say('规则模式已变更，请重新生成。');
  }
  rulesMode.addEventListener('change',syncRules);
  customRules.addEventListener('input',()=>{invalidate();say('自定义规则已变更。');});
  ads.addEventListener('change',()=>{invalidate();say('广告拦截选项已变更。');});
  document.querySelectorAll('[name="convert-mode"]').forEach(e=>e.addEventListener('change',syncMode));
  [urls,source,group,interval,include,exclude,partial].forEach(e=>e.addEventListener('input',()=>{invalidate();say('配置已变更，请重新生成。');}));
  template.addEventListener('input',()=>{rulesMode.value='template';syncRules();});
  byId('converter-example').addEventListener('click',()=>{
    source.value=SAMPLE;urls.value='';invalidate();say('已加载虚构示例，不包含可用真实节点。');
  });
  byId('converter-template-reset').addEventListener('click',()=>{template.value=DEFAULT_TEMPLATE;group.value=DEFAULT_GROUP;rulesMode.value='system';customRules.value='';ads.checked=false;syncRules();say('已恢复系统智能分流模板。');});
  function clear(){
    invalidate();byId('hosting-token').value='';byId('hosting-name').value='';target.value='openclash';byId('advanced-settings').open=false;urls.value='';source.value='';template.value=DEFAULT_TEMPLATE;group.value=DEFAULT_GROUP;interval.value='3600';include.value='';exclude.value='';partial.checked=false;rulesMode.value='system';customRules.value='';ads.checked=false;syncRules();
    byId('converter-source-file').value='';byId('converter-template-file').value='';say('已清空输入、配置和文件选择；已下载、复制或发出的请求无法撤回。');
  }
  byId('converter-clear').addEventListener('click',clear);
  window.addEventListener('pagehide',clear);
  async function loadFile(el,dest){
    const file=el.files?.[0];if(!file)return;
    try{if(file.size>MAX_BYTES)throw Error('文件过大');dest.value=await file.text();if(dest===template){rulesMode.value='template';syncRules();}else invalidate();say('已在当前页面载入本地文件。');}
    catch{say('文件无法读取或超过 1 MiB。','error');}finally{el.value='';}
  }
  byId('converter-source-file').addEventListener('change',e=>loadFile(e.target,source));
  byId('converter-template-file').addEventListener('change',e=>loadFile(e.target,template));
  generate.addEventListener('click',async()=>{
    const token=hosted?byId('hosting-token').value.trim():'';
    const name=hosted?(byId('hosting-name').value.trim()||targetLabels[target.value]+' 订阅'):'';
    if(hosted&&!token){say('请输入管理员令牌，即可一键生成私有链接。','error');byId('hosting-token').focus();return;}
    invalidate();const ticket=generation;generate.disabled=true;say('处理中…');
    const opts={template:template.value,groupName:group.value.trim(),include:include.value,exclude:exclude.value,ruleMode:rulesMode.value,customRules:customRules.value,blockAds:rulesMode.value==='system'&&ads.checked};
    try{
      const addresses=urlList(urls.value);
      let built, message;
      if(mode()==='provider'){
        built=buildProvider({...opts,urls:addresses,interval:interval.value});
        message=`已生成 ${built.count} 个原始订阅源，保留你的基础规则。未发起网络请求；由客户端导入后更新。`;
      }else{
        const sources=source.value.trim()?[source.value]:[];
        if(!addresses.length&&!sources.length)throw Error('请填写订阅链接或导入节点内容。');
        for(const address of addresses){if(ticket!==generation)return;sources.push(await fetchDirect(address));}
        if(ticket!==generation)return;
        built=buildSnapshot({...opts,sources,allowPartial:partial.checked});
        message=`已新增 ${built.count} 个节点；原始 ${built.total} 个，去重 ${built.duplicates} 个，${built.issues.length} 条不支持提示。`;
        if(built.issues.length)message+=' 已按你的选择跳过无法转换的节点。';
        if(built.insecure)message+=` 注意：${built.insecure} 个新增节点的原配置跳过证书验证。`;
      }
      if(ticket!==generation)return;
      latest=built.yaml;output.value=latest;result.hidden=false;summary.textContent=targetLabels[target.value]+' · '+message;
      if(hosted){
        byId('hosting-token').value='';
        await publishProfile({name,token,ticket});
      }else say('本地配置已生成。完整在线链接需要连接自己的私有托管入口。','ok');
    }catch(err){if(ticket===generation)say(err instanceof Error?err.message:'转换失败。','error');}
    finally{if(ticket===generation)generate.disabled=false;}
  });
  byId('converter-download').addEventListener('click',()=>{
    if(!latest)return;const url=URL.createObjectURL(new Blob([latest],{type:'application/yaml;charset=utf-8'}));
    const a=document.createElement('a');a.href=url;a.download='vanyu-'+target.value+'.yaml';a.click();setTimeout(()=>URL.revokeObjectURL(url),1500);say('已发起本地 YAML 下载。','ok');
  });
  byId('converter-copy').addEventListener('click',async()=>{
    if(!latest)return;
    try{await navigator.clipboard.writeText(latest);say('已复制敏感配置到剪贴板，请妥善保管。','ok');}
    catch{reveal.open=true;output.focus();output.select();say('浏览器不允许自动复制，已选中配置，可手动复制。');}
  });
  async function publishProfile({name,token,ticket}){
    try{
      const res=await fetch('../api/profiles',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+token},body:JSON.stringify({name,yaml:latest}),credentials:'omit',cache:'no-store',redirect:'error',referrerPolicy:'no-referrer'});
      if(!res.ok)throw Error('托管失败（HTTP '+res.status+'），请检查服务器配置和令牌。');
      const data=await res.json();
      if(ticket!==generation)return;
      const link=new URL(data.url);
      if(link.protocol!=='https:'||link.origin!==location.origin)throw Error('服务器返回了非当前 HTTPS 站点的链接，请检查路由。');
      byId('hosting-link').value=link.href;byId('hosting-link').type='password';byId('hosting-result').hidden=false;byId('hosting-fields').hidden=false;
      say('已生成完整私有订阅链接。'+targetTips[target.value]+' 请仅自己保存。','ok');
    }catch(e){if(ticket===generation)say((e instanceof Error?e.message:'托管失败。')+' 本地配置仍可下载。','error');}
  }
  if(hosted) {
    byId('hosting-auth').hidden=false;byId('static-notice').hidden=true;generate.textContent='一键生成订阅链接';
    byId('hosting-reveal').addEventListener('click',()=>{const field=byId('hosting-link');field.type=field.type==='password'?'text':'password';});
    byId('hosting-copy').addEventListener('click',async()=>{const field=byId('hosting-link');if(!field.value)return;try{await navigator.clipboard.writeText(field.value);say('已复制私有链接。','ok');}catch{field.type='text';field.focus();field.select();say('已选中链接，请手动复制。');}});
  }
  template.value=DEFAULT_TEMPLATE;
  syncMode();syncRules();

const themeButton=document.querySelector('#theme-toggle');
if(window.matchMedia('(prefers-color-scheme: dark)').matches)document.documentElement.dataset.theme='dark';
themeButton.addEventListener('click',()=>document.documentElement.dataset.theme=document.documentElement.dataset.theme==='dark'?'light':'dark');
if(hosted)document.querySelector('#hosting-home').hidden=false;
