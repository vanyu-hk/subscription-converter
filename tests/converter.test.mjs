import assert from 'node:assert/strict';
import {
  DEFAULT_TEMPLATE, DEFAULT_GROUP, SAMPLE, parseSource, parseURI, readYaml,
  buildProvider, buildSnapshot, urlList, validateUrl, fetchDirect, MAX_BYTES,
} from '../src/converter.mjs';
const b64 = s => Buffer.from(s,'utf8').toString('base64');
const parseOutput = r => readYaml(r.yaml);
const fixtureURL = 'https://subscription.example.invalid/example?token=DEMO_NOT_SECRET';
const provider = buildProvider({urls:[fixtureURL,fixtureURL],template:DEFAULT_TEMPLATE,include:'日本, US+',exclude:'测试',interval:3600});
const pv=parseOutput(provider);
assert.equal(provider.count,1);
assert.equal(pv['proxy-providers']['Vanyu-1'].url,fixtureURL);
assert.equal(pv['proxy-providers']['Vanyu-1'].filter,'(?i)(日本|US\\+)');
assert.equal(pv['proxy-providers']['Vanyu-1']['exclude-filter'],'(?i)(测试)');
assert.deepEqual(pv['proxy-groups'][0].use,['Vanyu-1']);
assert.deepEqual(pv.rules,readYaml(DEFAULT_TEMPLATE).rules);
assert.throws(()=>buildProvider({urls:[fixtureURL],template:DEFAULT_TEMPLATE,groupName:'未知'}),/没有指定/);
assert.throws(()=>buildProvider({urls:[fixtureURL],template:DEFAULT_TEMPLATE,interval:1}),/间隔/);
for(const bad of ['http://example.invalid/','https://a:b@example.invalid/','https://example.invalid/#secret','file:///tmp/x','javascript:alert(1)'])assert.throws(()=>validateUrl(bad));
assert.throws(()=>urlList(Array.from({length:9},(_,i)=>'https://example.invalid/'+i).join('\n')),/最多/);
assert.equal(urlList(fixtureURL+'\n'+fixtureURL).length,1);
const uriResult=parseSource(SAMPLE);
assert.equal(uriResult.nodes.length,3);assert.deepEqual(uriResult.issues,[]);
assert.equal(parseSource(b64(SAMPLE)).nodes.length,3);
assert.equal(parseSource(b64(SAMPLE).replace(/(.{50})/g,'$1\n')).nodes.length,3);
const real=parseURI('vless://00000000-0000-4000-8000-000000000002@[2001:db8::1]:24443?type=tcp&security=reality&flow=xtls-rprx-vision&sni=example.invalid&fp=chrome&pbk=DEMO-PUBLIC-KEY&sid=ab12&spx=%2F&encryption=none#V6');
assert.equal(real.server,'2001:db8::1');assert.equal(real.flow,'xtls-rprx-vision');assert.equal(real['reality-opts']['short-id'],'ab12');
assert.equal(parseURI('vless://00000000-0000-4000-8000-000000000002@example.invalid:443?security=tls&type=ws&path=%2Fdemo&host=demo.example.invalid#WS')['ws-opts'].headers.Host,'demo.example.invalid');
assert.equal(parseURI('vless://00000000-0000-4000-8000-000000000002@example.invalid:443?security=tls&type=xhttp&path=%2Fdemo&host=demo.example.invalid&mode=auto#XHTTP')['xhttp-opts'].mode,'auto');
const ss = parseURI('ss://'+b64('aes-128-gcm:example-only')+'@demo.example.invalid:443#SS');
assert.equal(ss.password,'example-only');
assert.equal(parseURI('ss://'+b64('aes-128-gcm:example-only@demo.example.invalid:443')+'#SS').cipher,'aes-128-gcm');
const vm = parseURI('vmess://'+b64(JSON.stringify({v:'2',ps:'Demo',add:'demo.example.invalid',port:'443',id:'00000000-0000-4000-8000-000000000003',aid:'0',scy:'auto',net:'ws',type:'none',host:'demo.example.invalid',path:'/test',tls:'tls'})));
assert.equal(vm['ws-opts'].path,'/test');assert.equal(vm.tls,true);
const yaml=`mixed-port: 5555
external-controller: 0.0.0.0:9999
secret: SHOULD_NOT_COPY
rules: [MATCH,DIRECT]
proxies:
 - {name: Test, type: trojan, server: demo.example.invalid, port: 443, password: example-only}`;
const snap=buildSnapshot({sources:[SAMPLE,SAMPLE,yaml],template:DEFAULT_TEMPLATE});
const sm=parseOutput(snap);
assert.equal(snap.count,4);assert.equal(snap.duplicates,3);
assert.equal(sm['mixed-port'],7890);
assert(!('external-controller' in sm));assert(!('secret' in sm));assert(!snap.yaml.includes('SHOULD_NOT_COPY'));
assert.deepEqual(sm.rules,readYaml(DEFAULT_TEMPLATE).rules);
assert.equal(sm['proxy-groups'][0].proxies.length,4);
const sameName=buildSnapshot({sources:[SAMPLE,SAMPLE.replace('demo-us.example.invalid:443','different.example.invalid:443')],template:DEFAULT_TEMPLATE});
assert(parseOutput(sameName).proxies.some(p=>p.name==='示例-US (2)'));
const filtered=buildSnapshot({sources:[SAMPLE],template:DEFAULT_TEMPLATE,include:'JP,HK',exclude:'HK'});
assert.equal(filtered.count,1);
assert.throws(()=>buildSnapshot({sources:[SAMPLE+'\nfoo://not-supported'],template:DEFAULT_TEMPLATE}),/未生成/);
const partial=buildSnapshot({sources:[SAMPLE+'\nfoo://not-supported'],template:DEFAULT_TEMPLATE,allowPartial:true});
assert.equal(partial.count,3);assert.equal(partial.issues.length,1);
assert.throws(()=>readYaml('a: &a [1,2]\nb: *a'));
assert.throws(()=>readYaml('__proto__: {polluted: true}'));
assert.equal({}.polluted,undefined);
assert.throws(()=>parseSource('x'.repeat(MAX_BYTES+1)));
let seen;
const received=await fetchDirect(fixtureURL,{fetcher:async(url,opts)=>{seen={url,opts};return new Response(SAMPLE);}});
assert.equal(received,SAMPLE);assert.equal(seen.url,fixtureURL);
assert.equal(seen.opts.redirect,'error');assert.equal(seen.opts.credentials,'omit');assert.equal(seen.opts.referrerPolicy,'no-referrer');assert.equal(seen.opts.mode,'cors');
await assert.rejects(fetchDirect(fixtureURL,{fetcher:async()=>{throw Error('hidden token');}}),e=>!e.message.includes('hidden token')&&e.message.includes('客户端自动更新'));
await assert.rejects(fetchDirect(fixtureURL,{fetcher:async()=>new Response('x'.repeat(MAX_BYTES+1))}),/大小限制/);
console.log('PASS: providers, mixed URI/Base64/YAML snapshot, IPv6/REALITY/WS/XHTTP, filter, dedupe, template isolation, invalid input, safe direct-fetch failure');
