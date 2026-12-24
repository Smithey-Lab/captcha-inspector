import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {documentSignals,addressSummary,microsoftRedirect,collectBrowserEvidence,browserFindings,hasLoadedEvidence} from './captcha/browser-evidence.mjs';
const doc=(scheme,extra={})=>({scheme,origin:'https://example.com',captured:true,visibleContent:true,...extra});
test('browser-generated credential forms are flagged across blob, data and srcdoc documents',()=>{
 for(const scheme of ['blob:','data:','about:']){
  const e={documents:[doc(scheme,{passwordField:true})]};assert.equal(browserFindings(e).suspicious,true);
  assert.equal(hasLoadedEvidence({url:'blob:https://example.com/id',text:''},e),true);
 }
 assert.equal(browserFindings({documents:[doc('blob:',{emailField:true,loginLanguage:true})]}).suspicious,true);
});
test('blob previews, ordinary sign-in and standalone OAuth/worker evidence are not phishing verdicts',()=>{
 for(const e of [{documents:[doc('blob:')]},{documents:[doc('https:',{passwordField:true})]},{documents:[doc('blob:',{emailField:true})]},{documents:[doc('https:',{workerControlled:true})],microsoftRedirect:{origin:'https://login.microsoftonline.com',destinationOrigin:'https://teams.microsoft.com'}}])assert.equal(browserFindings(e).suspicious,false);
 assert.equal(hasLoadedEvidence({url:'about:blank',text:''},{documents:[]}),false);
});
test('address and OAuth evidence excludes credentials, paths, parameters and blob identifiers',()=>{
 assert.deepEqual(addressSummary('blob:https://example.com/private-id'),{scheme:'blob:',origin:'https://example.com'});
 const url='https://login.microsoftonline.com/common/oauth2/v2.0/authorize?state=PRIVATE&redirect_uri='+encodeURIComponent('https://teams.microsoft.com/private?token=SECRET');
 assert.deepEqual(microsoftRedirect(url),{origin:'https://login.microsoftonline.com',destinationOrigin:'https://teams.microsoft.com'});
 assert.equal(microsoftRedirect(url.replace('login.microsoftonline.com','login.microsoftonline.com.evil.test')),null);
 assert.doesNotMatch(JSON.stringify(microsoftRedirect(url)),/PRIVATE|SECRET|private/);
});
test('collection is capped and failed frame reads do not erase other documents',async()=>{
 let calls=0;const frames=Array.from({length:10},(_,i)=>({url:()=>i?'blob:https://example.com/id':'https://example.com/path?secret=yes',evaluate:async()=>{calls++;if(i===1)throw Error('detached');return {passwordField:i===2,visibleContent:true};}}));
 const e=await collectBrowserEvidence({frames:()=>frames},{serviceWorkers:()=>[]},'https://example.com');
 assert.equal(calls,8);assert.equal(e.framesOmitted,2);assert.equal(e.framesFailed,1);assert.equal(browserFindings(e).suspicious,true);
 assert.doesNotMatch(JSON.stringify(e),/secret|\/path|\/id/);
});
// Runs the serialized function the way page.evaluate does, against a counting DOM stand-in.
function signals(fields,text=''){
 let checks=0;
 const inputs=fields.map(f=>({type:'text',autocomplete:'',name:'',shown:false,...f,getBoundingClientRect(){checks++;return this.shown?{width:200,height:30}:{width:0,height:0};}}));
 const document={body:{innerText:text},scripts:[],querySelectorAll:selector=>selector==='input'?inputs:selector==='input:not([type="hidden" i])'?inputs.filter(e=>e.type!=='hidden'):assert.fail('unexpected selector '+selector)};
 const result=vm.runInNewContext(`(${documentSignals})()`,{document,location:{protocol:'blob:',origin:'null'},navigator:{},getComputedStyle:e=>({visibility:e.shown?'visible':'hidden',display:'block'})});
 return {...result,checks};
}
const many=(count,field)=>Array.from({length:count},()=>field);
test('hidden inputs cannot push visible credential fields out of the scan',()=>{
 for(const filler of [{type:'hidden'},{type:'text'},{type:'password'},{type:'email'}]){
  const r=signals([...many(1000,filler),{type:'email',shown:true},{type:'password',shown:true}]);
  assert.equal(r.passwordField,true,filler.type);assert.equal(r.emailField,true,filler.type);assert.equal(r.visibleContent,true);assert.equal(r.inputsTruncated,false);
 }
 const named=signals([...many(500,{type:'hidden'}),{name:'loginfmt',shown:true},{autocomplete:'section-a current-password',shown:true}]);
 assert.equal(named.emailField,true);assert.equal(named.passwordField,true);
});
test('hidden credential fields alone are not reported as a visible form',()=>{
 const r=signals([...many(300,{type:'password'}),{type:'text',shown:true}]);
 assert.equal(r.passwordField,false);assert.equal(r.emailField,false);assert.equal(r.visibleContent,true);
});
test('the input scan stays bounded on hostile pages and says when it was cut short',()=>{
 const flood=signals([...many(50000,{type:'password'}),{type:'password',shown:true}]);
 assert.ok(flood.checks<=4000,`${flood.checks} layout checks`);assert.equal(flood.inputsTruncated,true);
 const plain=signals(many(50000,{type:'text'}));
 assert.ok(plain.checks<=4000,`${plain.checks} layout checks`);assert.equal(plain.inputsTruncated,true);
 assert.equal(signals([{type:'password',shown:true}]).inputsTruncated,false);
});
