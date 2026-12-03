"use strict";
const $=id=>document.getElementById(id);
const themeKey="mcp-gateway-theme";
const systemTheme=window.matchMedia("(prefers-color-scheme: dark)");
function readTheme(){try{return localStorage.getItem(themeKey)}catch{return null}}
function applyTheme(){
 const saved=readTheme(), dark=saved==="dark"||(saved!=="light"&&systemTheme.matches);
 document.documentElement.dataset.theme=dark?"dark":"light";
 $("theme-toggle").textContent=dark?"라이트 모드":"다크 모드";
 $("theme-toggle").setAttribute("aria-label",dark?"라이트 모드로 전환":"다크 모드로 전환");
}
$("theme-toggle").onclick=()=>{const next=document.documentElement.dataset.theme==="dark"?"light":"dark";try{localStorage.setItem(themeKey,next)}catch{}document.documentElement.dataset.theme=next;$("theme-toggle").textContent=next==="dark"?"라이트 모드":"다크 모드";$("theme-toggle").setAttribute("aria-label",next==="dark"?"라이트 모드로 전환":"다크 모드로 전환")};
systemTheme.addEventListener("change",()=>{if(!readTheme())applyTheme()});
applyTheme();
const state={servers:[],selected:null,detail:null,openTools:new Set()};
const el=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n};
const btn=(text,fn,cls="small")=>{const n=el("button",text,cls);n.type="button";n.dataset.action="true";n.disabled=working;n.onclick=()=>perform(fn);return n};
async function api(path,method="GET",data){
 const options={method,cache:"no-store",credentials:"same-origin"};
 if(data!==undefined){options.headers={"Content-Type":"application/json"};options.body=JSON.stringify(data)}
 const res=await fetch(path,options), result=await res.json();
 if(!res.ok)throw Error(result.error||"요청 실패");return result;
}
function notice(msg){$("notice").hidden=false;$("notice").textContent=msg}
let working=false;
function setWorking(value){working=value;for(const b of document.querySelectorAll("[data-action],#add-server"))b.disabled=value}
async function perform(fn){if(working)return;setWorking(true);try{await fn()}catch(e){notice(e.message||"요청 실패")}finally{try{await load()}catch{notice("목록을 불러올 수 없습니다.")}finally{setWorking(false)}}}
function status(text,kind=""){return el("span",text,"status "+kind)}
function field(name,label,{value="",type="text",required=false,options=null,placeholder=""}={}){
 const l=el("label",undefined,"field");l.append(el("span",label));const input=el(options?"select":"input");input.name=name;input.required=required;
 if(options){for(const [v,t] of options){const o=el("option",t);o.value=v;input.append(o)}}else{input.type=type;input.placeholder=placeholder;input.autocomplete="off"}
 input.value=value;l.append(input);return l;
}
function modal(title,fields,submit,caption="저장"){
 $("dialog-title").textContent=title;$("fields").replaceChildren(...fields);$("form-error").textContent="";$("submit").textContent=caption;
 $("form").onsubmit=async e=>{e.preventDefault();$("submit").disabled=true;let followUp;try{followUp=await submit(Object.fromEntries(new FormData($("form"))));await load();$("dialog").close();$("fields").replaceChildren()}catch(err){$("form-error").textContent=err.message||"요청 실패";return}finally{$("submit").disabled=false}if(typeof followUp==="function")await followUp()};
 $("dialog").showModal();
}
for(const id of ["cancel","close"])$(id).onclick=()=>$("dialog").close();
$("dialog").addEventListener("close",()=>{$("fields").replaceChildren();$("form-error").textContent=""});
async function load(){
 state.servers=await api("/api/servers");
 if(!state.servers.some(s=>s.id===state.selected))state.selected=state.servers[0]?.id||null;
 state.detail=state.selected?await api("/api/servers/"+state.selected):null;renderList();renderDetail();
}
function renderList(){
 const filter=$("filter").value.toLowerCase(),list=$("servers");list.replaceChildren();$("server-count").textContent=state.servers.length+"개";
 for(const s of state.servers.filter(s=>s.name.toLowerCase().includes(filter))){
  const b=btn("",async()=>{state.selected=s.id},"serveritem");b.setAttribute("aria-current",s.id===state.selected?"true":"false");
  b.append(el("strong",s.name),status(s.enabled?"활성":"비활성",s.enabled?"ok":""));list.append(b)
 }
 if(!list.children.length)list.append(el("p","등록된 서버가 없습니다.","muted"));
}
$("filter").oninput=renderList;
function serverForm(s=null){
 modal(s?"서버 수정":"서버 추가",[field("name","서버 이름",{value:s?.name||"",required:true}),field("url","Streamable HTTP URL",{value:s?.url||"",required:true,placeholder:"https://example.com/mcp"})],async data=>{
 const result=await api(s?"/api/servers/"+s.id:"/api/servers",s?"PATCH":"POST",data);state.selected=result.id;notice(s?"서버가 수정되었습니다.":"서버가 등록되었습니다. 연결 계정을 추가하세요.");
 });
}
$("add-server").onclick=()=>serverForm();
function confirmation(title,message,fn){modal(title,[el("p",message)],async()=>{await fn();notice("삭제 또는 연결 해제가 완료되었습니다.")},"확인")}
function authFields(method){
 if(method==="auto")return [el("p","저장하면 MCP 연결과 OAuth 메타데이터를 검사해 None 또는 OAuth를 자동 선택합니다. API Key를 쓰는 서버는 인증 방식을 직접 선택하세요.","muted")];
 if(method==="api_key")return [field("header","인증 헤더",{value:"X-API-Key",required:true}),field("value","API Key / Token",{type:"password",required:true})];
 if(method==="oauth"){
  const help=el("p","설정은 자동으로 검색됩니다. 저장 후 ‘인증 연결’을 누르면 Gateway가 OAuth 서버를 찾고 Client를 자동 등록합니다. 로그인과 권한 승인은 공급자 화면에서 진행하세요.","muted");
  const advanced=el("details"),summary=el("summary","고급 설정 · 직접 발급받은 OAuth 정보가 있을 때만 입력");
  advanced.append(summary,field("client_id","Client ID"),field("client_secret","Client Secret",{type:"password"}),field("issuer","Issuer URL"),field("scopes","Scopes (공백 구분)"));
  return [help,advanced];
 }return [];
}
function oauthSettings(data){const o={};for(const k of ["client_id","client_secret","issuer"])if(data[k])o[k]=data[k];if(data.scopes)o.scopes=data.scopes.trim().split(/\s+/);return o}
async function addConnection(s){
 const method=field("method","인증 방식",{value:"auto",options:[["auto","자동 감지"],["none","None"],["oauth","OAuth"],["api_key","API Key / Token"]]});
 const extra=el("div"), hint=el("p","저장할 때 서버를 자동 검사합니다.","muted");
 const detect=btn("지금 검사",async()=>{const d=await api("/api/servers/"+s.id+"/detect","POST",{});if(d.method){method.querySelector("select").value=d.method;update();hint.textContent=d.method==="oauth"?"OAuth 서버 확인됨 — 저장하면 자동 등록과 인증을 시작합니다.":"인증 없는 MCP 서버 확인됨."}else hint.textContent=d.message||"인증 방식을 자동으로 확인할 수 없습니다."});
 function update(){extra.replaceChildren(...authFields(method.querySelector("select").value))}
 method.querySelector("select").onchange=update;update();
 modal("Connection 추가",[field("name","계정 표시명",{required:true}),method,detect,hint,extra],async data=>{
 if(data.method==="auto"){const d=await api("/api/servers/"+s.id+"/detect","POST",{});if(!d.method)throw Error(d.message||"인증 방식을 자동으로 확인할 수 없습니다. 인증 방식을 직접 선택하세요.");data.method=d.method}
 const payload={name:data.name,method:data.method};if(data.method==="api_key"){payload.header=data.header;payload.value=data.value}if(data.method==="oauth")payload.oauth=oauthSettings(data);
 const c=await api("/api/servers/"+s.id+"/connections","POST",payload);
 if(c.auth_method!=="oauth"){try{await api("/api/connections/"+c.id+"/connect","POST",{});notice("연결 및 도구 목록 수집 완료")}catch(e){notice(e.message+" — 등록은 유지됩니다.")}}
 else return ()=>perform(()=>oauth(c,false));
 });
}
async function oauth(c,reconnect){
 const path="/api/connections/"+c.id+"/oauth";
 await api(path,"POST",{reconnect});
 const message=el("p","OAuth 연결을 준비하고 있습니다.","muted"),link=el("a","인증 페이지 열기");link.hidden=true;link.target="_blank";link.rel="noopener noreferrer";
 modal("OAuth 연결",[message,link,el("p","Gateway가 실행되는 기기의 브라우저에서 인증하세요. 실제 계정 권한은 공급자 화면에서 확인합니다.","muted")],async()=>{await api(path,"DELETE");notice("OAuth 연결 작업 종료")},"작업 종료");
 const dialog=$("dialog");const cancel=()=>{api(path,"DELETE").catch(()=>{});};dialog.addEventListener("close",cancel,{once:true});
 for(let i=0;i<180&&dialog.open;i++){
  const j=await api(path);
  if(j.state==="authorize"&&j.url){const u=new URL(j.url);if(u.protocol==="https:"||(u.protocol==="http:"&&["localhost","127.0.0.1","[::1]"].includes(u.hostname))){link.href=u.href;link.hidden=false;message.textContent="인증 페이지에서 승인 후 돌아오세요."}}
  if(j.state==="failed"){message.textContent=j.message||"OAuth 연결을 시작하지 못했습니다.";link.hidden=true;return}
  if(["connected","cancelled"].includes(j.state)){dialog.removeEventListener("close",cancel);dialog.close();notice(j.state==="connected"?"OAuth 연결 완료":"OAuth 연결이 취소되었습니다.");await load();return}
  await new Promise(r=>setTimeout(r,1000));
 }
}
function renderDetail(){
 const d=$("detail"),s=state.detail;d.replaceChildren();
 if(!s){const empty=el("div",undefined,"empty");empty.append(el("h2","등록된 서버가 없습니다"),el("p","서버 URL을 직접 등록하여 시작하세요.","muted"),btn("+ 서버 추가",()=>serverForm(),"primary"));d.append(empty);return}
 const head=el("div",undefined,"serverhead"),title=el("div");title.append(el("h2",s.name),el("p",s.url,"url"),status(s.enabled?"활성":"비활성",s.enabled?"ok":""));
 const actions=el("div",undefined,"toolbar");actions.append(btn(s.enabled?"비활성화":"활성화",async()=>{await api("/api/servers/"+s.id,"PATCH",{enabled:!s.enabled});notice("서버 상태 변경 완료")}),btn("수정",()=>serverForm(s)),btn("서버 삭제",()=>confirmation("서버 삭제","하위 Connection 및 로컬 인증정보도 제거됩니다. 외부 데이터는 삭제하지 않습니다.",()=>api("/api/servers/"+s.id,"DELETE")),"small danger"));head.append(title,actions);d.append(head);
 const group=el("div",undefined,"group"),gh=el("div",undefined,"sectionhead");gh.append(el("h2","Connections"),btn("+ Connection 추가",()=>addConnection(s),"primary small"));group.append(gh);d.append(group);
 if(!s.connections.length)group.append(el("p","연결 계정이 없습니다. Connection을 추가하세요.","muted"));
 const states={connected:"연결됨",disconnected:"연결 대기",failed:"연결 실패",reconnect_required:"재연결 필요"};
 for(const c of s.connections){
  const card=el("article",undefined,"connection"),row=el("div",undefined,"rowhead"),info=el("div");
  info.append(el("h3",c.display_name),el("p",c.auth_method==="api_key"?"API Key / Token":c.auth_method==="oauth"?"OAuth":"None","muted"),status(states[c.status]||c.status,c.status==="connected"?"ok":"bad"));row.append(info);
  const bar=el("div",undefined,"toolbar"),path="/api/connections/"+c.id;
  bar.append(btn("연결 테스트",async()=>{await api(path+"/test","POST",{});notice("연결 확인 완료")}),btn("Refresh",async()=>{await api(path+"/refresh","POST",{});notice("도구 목록 갱신 완료")}));
  if(c.auth_method==="oauth")bar.append(btn(c.status==="connected"?"재연결":"인증 연결",()=>oauth(c,c.status!=="disconnected")));
  else {bar.append(btn(c.status==="connected"?"재연결":"연결",async()=>{await api(path+"/reconnect","POST",{});notice("연결 완료")}));if(c.auth_method==="api_key")bar.append(btn("인증정보 변경",()=>modal("인증정보 변경",authFields("api_key"),async data=>{await api(path+"/reconnect","POST",data);notice("재연결 완료")})))}
  bar.append(btn("연결 해제",()=>confirmation("Connection 연결 해제","선택한 Connection과 로컬 인증정보만 제거됩니다.",()=>api(path,"DELETE")),"small danger"));row.append(bar);card.append(row);
  const box=el("div",undefined,"toolbox"),isOpen=state.openTools.has(c.id),toggle=el("button",undefined,"tooltoggle"),meta=el("span",undefined,"tooltoggle-meta"),caret=el("span","▾","tooltoggle-caret"),list=el("div",undefined,"toollist");
  toggle.type="button";toggle.setAttribute("aria-expanded",String(isOpen));caret.setAttribute("aria-hidden","true");list.hidden=!isOpen;
  meta.append(el("h3","도구 목록 · "+c.tools.length+"개"),status(c.catalog.status==="failed"?"갱신 실패 · 마지막 정상 목록 유지":c.catalog.has_snapshot?"저장된 목록":"수집 대기",c.catalog.status==="failed"?"bad":""));
  toggle.append(meta,caret);
  if(!c.tools.length)list.append(el("p","수집된 도구가 없습니다.","muted"));
  for(const t of c.tools){const details=el("details"),summary=el("summary",t.name);details.append(summary,el("p",t.description||"설명 없음","muted"),el("pre",JSON.stringify(t,null,2)));list.append(details)}
  toggle.onclick=()=>{const next=!state.openTools.has(c.id);if(next)state.openTools.add(c.id);else state.openTools.delete(c.id);toggle.setAttribute("aria-expanded",String(next));list.hidden=!next};
  box.append(toggle,list);card.append(box);group.append(card);
 }
}
load().catch(()=>notice("관리 API에 연결할 수 없습니다."));
