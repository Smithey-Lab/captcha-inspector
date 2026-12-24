'use strict';

// Evidence-only classification. Never execute a captured command or treat page text
// as instructions to the scanner. Provider branding alone establishes no trust.
const {detectProviders}=require('./providers.cjs');
const MAX_TEXT=100000;
const MAX_SOURCE=200000;
const clip=(value,length)=>typeof value==='string'?value.slice(0,length):'';
function normalized(value){return value.normalize('NFKC').replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g,'').replace(/\s+/g,' ');}
function excerpt(text,match){const start=Math.max(0,match.index-70);return text.slice(start,Math.min(text.length,match.index+match[0].length+110));}
const PASTE=/(?:ctrl|control|command|cmd|⌘)\s*\+\s*v\b|paste.{0,50}(?:command|code|terminal|powershell)|(?:copy|copied).{0,60}(?:clipboard|command)/i;
const CLIPBOARD=/navigator\s*\.\s*clipboard\s*\.\s*write(?:Text)?\s*\(|execCommand\s*\(\s*['"]copy['"]/i;
// "Terminal" alone also means airports, card readers and ordinary developer docs, so it
// only counts as a shell instruction next to other lure evidence.
const TERMINAL=/(?:open|launch|press|use).{0,35}terminal/i;
function analyze(snapshot={}) {
  const text=normalized(clip(snapshot.text,MAX_TEXT));
  const scripts=normalized(clip(snapshot.inlineScripts,MAX_SOURCE));
  const findings=[];
  function find(id,title,pattern,source,severity,description,sourceLabel){
    const match=pattern.exec(source);if(!match)return false;
    findings.push({id,title,severity,description,evidence:excerpt(source,match),source:sourceLabel||(source===text?'visible text':'inline script')});return true;
  }
  const verification=find('verification','Human-verification language',/captcha|verify.{0,40}(?:human|robot)|(?:not|aren.t)\s+a\s+robot|human\s+verification|security\s+(?:check|verification)|(?:browser|chrome|edge).{0,35}(?:repair|fix|update)/i,text,'info','This wording is common on both genuine and fake verification pages.');
  const runDialog=(pattern)=>find('run-dialog','Operating-system command prompt instructions',pattern,text,'high','Web verification should not require opening a local command shell or the Windows Run dialog.');
  let run=runDialog(/(?:windows|win|⊞)\s*(?:key\s*)?(?:\+|and)\s*r\b|(?:open|launch|press|use).{0,35}(?:powershell|windows terminal|run dialog|command prompt)|(?:cmd|powershell)\.exe/i);
  if(!run){
    if(verification||PASTE.test(text)||CLIPBOARD.test(scripts))run=runDialog(TERMINAL);
    else find('terminal-mention','Terminal mentioned',TERMINAL,text,'info','Ordinary pages mention terminals too. No verification, paste or clipboard evidence was found alongside this wording.');
  }
  const paste=find('paste-command','Clipboard paste instructions',PASTE,text,'medium','Paste instructions become concerning when paired with verification and operating-system actions.');
  const payload=find('shell-command','Shell or script execution markers',/powershell\b.{0,70}(?:-enc(?:odedcommand)?\b|-executionpolicy\b|-windowstyle\b)|\b(?:mshta|rundll32|regsvr32|wscript|cscript)(?:\.exe)?\b|\b(?:curl|wget)\b.{0,100}\|\s*(?:bash|sh)\b|\b(?:invoke-expression|downloadstring)\b/i,text+' '+scripts,'high','A command marker was found in captured content. It has not been executed or confirmed malicious.','visible text or inline script');
  const clipboard=find('clipboard-write','Page code writes to the clipboard',CLIPBOARD,scripts,'medium','Clipboard APIs also have legitimate uses. This is supporting evidence, not a standalone verdict.');
  const download=find('download-verification','Download requested for verification',/(?:download|install).{0,70}(?:verif|captcha|security update|browser update)|(?:verif|captcha).{0,70}(?:download|install)/i,text,'high','A download or installation request associated with verification needs investigation.');
  const providerEvidence=detectProviders(snapshot);
  const providers=providerEvidence.map(e=>e.provider+' '+(e.source==='script'?'script':e.source==='iframe'?'iframe':'widget marker'));
  let verdict='No strong ClickFix indicators observed',level='inconclusive';
  if(verification && ((run&&paste)||(payload&&clipboard)||(download&&paste))){verdict='Strong fake-verification / ClickFix indicators';level='high';}
  else if(run||payload||download||(verification&&clipboard&&paste)){verdict='Suspicious instructions require review';level='suspicious';}
  else if(verification||providers.length){verdict='Verification page observed; authenticity unconfirmed';level='inconclusive';}
  const coverage={textCaptured:!!text,inlineScriptsCaptured:!!scripts,textTruncated:typeof snapshot.text==='string'&&snapshot.text.length>MAX_TEXT,inlineScriptsTruncated:typeof snapshot.inlineScripts==='string'&&snapshot.inlineScripts.length>MAX_SOURCE};
  coverage.widgetMarkersChecked=Array.isArray(snapshot.widgetMarkers);
  coverage.frameUrlsChecked=Array.isArray(snapshot.frameUrls);
  if(!text&&!scripts&&!providers.length){verdict='Insufficient page evidence';level='inconclusive';}
  return {schemaVersion:1,level,verdict,findings,providerIndicators:[...new Set(providers)],providerEvidence,coverage,limitations:[
    'This is a heuristic assessment of captured page evidence, not a malware verdict or a guarantee of safety.',
    'Behavior may differ by visitor, location, interaction, timing, or browser fingerprint.',
    'Obfuscated code, uncaptured external scripts, closed shadow roots, image-only instructions, and content inside inaccessible frames can hide behavior. No OCR or external-script execution is performed.',
    'No downloaded file or captured command was executed. CAPTCHA presence and provider scripts do not prove authenticity.'
  ]};
}
exports.analyze=analyze;
