import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {readYaml} from '../src/converter.mjs';

const markup=readFileSync(new URL('../index.html',import.meta.url),'utf8');
const ids=[...markup.matchAll(/\bid="([^"]+)"/g)].map(m=>m[1]);
assert.equal(new Set(ids).size,ids.length);
assert.match(markup,/<details id="advanced-settings" class="[^"]+">/);
assert.match(markup,/name="convert-mode" value="provider" checked/);
class Element {
  constructor(){this.value='';this.hidden=false;this.dataset={};this.handler={};this.open=false;this.checked=false;}
  addEventListener(event,fn){this.handler[event]=fn;}
  fire(event){return this.handler[event]?.({target:this});}
  focus(){}
  select(){}
}
for(const hosted of [false,true]){
  const elements=Object.fromEntries(ids.map(id=>[id,new Element()]));
  for (const [id,value] of Object.entries({'converter-target':'openclash','converter-rules-mode':'system','converter-group':'节点选择','converter-interval':'3600'}))elements[id].value=value;
  const provider=new Element();provider.value='provider';
  const snapshot=new Element();snapshot.value='snapshot';
  globalThis.document={
    getElementById:id=>elements[id],
    querySelector:q=>q==='#theme-toggle'?elements['theme-toggle']:provider,
    querySelectorAll:()=>[provider,snapshot],documentElement:{dataset:{}}
  };
  globalThis.window={addEventListener:()=>{},matchMedia:()=>({matches:false})};
  globalThis.location={pathname:hosted?'/private-subs/convert/':'/subscription-converter/',protocol:'https:',origin:'https://example.invalid'};
  const posts=[];
  globalThis.fetch=async(url,opts)=>{assert.equal(url,'../api/profiles');assert.equal(opts.headers.Authorization,'Bearer FAKE-ADMIN');posts.push(JSON.parse(opts.body));return {ok:true,json:async()=>({url:'https://example.invalid/private-subs/s/FAKE.yaml'})};};
  await import('../src/main.js?hosted='+hosted);
  elements['converter-urls'].value='https://example.invalid/source';
  elements['converter-target'].value='verge';elements['converter-target'].fire('change');
  if(hosted) elements['hosting-token'].value='FAKE-ADMIN';
  await elements['converter-generate'].fire('click');
  assert.equal(elements['converter-result'].hidden,false);
  const conf=readYaml(elements['converter-output'].value);
  assert.equal(conf['proxy-groups'].length,20);
  assert.equal(conf['proxy-providers']['Vanyu-1'].url,'https://example.invalid/source');
  assert.equal(posts.length,hosted?1:0);
  if(hosted){
    assert.equal(posts[0].yaml,elements['converter-output'].value);
    assert.match(elements['hosting-link'].value,/FAKE.yaml$/);
    assert.equal(elements['hosting-token'].value,'');
    assert.equal(elements['hosting-result'].hidden,false);
  }else{
    elements['converter-rules-mode'].value='custom';elements['converter-rules-mode'].fire('change');
    elements['converter-custom-rules'].value='DOMAIN-SUFFIX,example.invalid,DIRECT';
    await elements['converter-generate'].fire('click');
    assert.equal(readYaml(elements['converter-output'].value).rules[0],'DOMAIN-SUFFIX,example.invalid,DIRECT');
  }
  elements['converter-clear'].fire('click');assert.equal(elements['converter-output'].value,'');assert.equal(elements['hosting-link'].value,'');
  console.log('PASS simplified UI logic: '+(hosted?'one-click private hosting':'static generation and opt-in custom rules'));
}
