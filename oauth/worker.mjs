import { OAuthProvider } from "@cloudflare/workers-oauth-provider";

const ORIGIN = "https://seeder-oauth.tuplad.workers.dev";
const RESOURCE = ORIGIN + "/mcp";
const SEEDER = "https://seeder.tuplad.workers.dev/api/mcp";
const CLIENT = "https://chatgpt.com/oauth/client.json";
const CALLBACK = "https://chatgpt.com/connector_platform_oauth_redirect";
const SCOPE = "seeder:tasks";
const TOOL_NAMES = new Set([
 "whoami","list-projects","read-project","list-tasks","read-task","list-branches","list-spaces",
 "list-task-statuses","list-task-categories","list-task-labels","list-requests","read-request",
 "list-task-comments","list-request-comments","search","list-daily-tasks","read-project-notes",
 "list-color-swatches","list-project-activity","list-status-updates","list-commits",
 "create-task","update-task","update-task-status","set-task-category","create-project","update-project",
 "create-checklist-item","toggle-checklist-item","update-checklist-item","add-task-label","remove-task-label",
 "add-project-note","add-task-comment","create-task-status","create-task-category","create-task-label"
]);
const escape = (s) => String(s).replace(/[&<>"']/g, c => "&#"+c.charCodeAt(0)+";");
function plain(message, status=400) {
 return new Response(message,{status,headers:{"Cache-Control":"no-store","Content-Type":"text/plain; charset=utf-8","X-Content-Type-Options":"nosniff"}});
}
function jsonError(id, message, status=200) {
 return Response.json({jsonrpc:"2.0",id:id??null,error:{code:-32600,message}},{status,headers:{"Cache-Control":"no-store"}});
}
// Respond with a fresh document rather than a cross-origin redirect to a form POST.
// Chrome can block a cross-origin redirect under form-action 'self'. The new
// document never contains the PAT and only navigates to the verified callback.
function callbackPage(redirectTo, headers) {
 const target = new URL(redirectTo);
 const expected = new URL(CALLBACK);
 if (target.origin !== expected.origin || target.pathname !== expected.pathname || target.username || target.password) return plain("Invalid callback destination",403);
 const safe = escape(target.href);
 headers.delete("Location");
 headers.set("Content-Type","text/html; charset=utf-8");
 headers.set("Cache-Control","no-store");
 headers.set("Referrer-Policy","no-referrer");
 headers.set("X-Content-Type-Options","nosniff");
 headers.set("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'");
 return new Response(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="0;url=${safe}"><title>Return to ChatGPT</title><style>body{font:16px system-ui;max-width:33rem;margin:7vh auto;padding:1.5rem;color:#17212b}a{display:inline-block;padding:.7rem 1.2rem;background:#165ea4;color:white;border-radius:.5rem;text-decoration:none}</style><h1>Return to ChatGPT</h1><p>If the automatic redirect doesn't open, continue using the button below. Do not submit your Seeder token again.</p><a href="${safe}" rel="noreferrer">Continue to ChatGPT</a></html>`, {status:200,headers});
}
function validClient(r) {
 return r.clientId===CLIENT && r.redirectUri===CALLBACK && r.codeChallengeMethod==="S256" && !!r.codeChallenge;
}
async function upstream(env, pat, body) {
 return env.SEEDER.fetch(SEEDER,{method:"POST",redirect:"manual",headers:{"Content-Type":"application/json","Accept":"application/json, text/event-stream","Authorization":"Bearer "+pat},body:JSON.stringify(body)});
}
const apiHandler = {async fetch(req,env,ctx) {
 if(new URL(req.url).pathname!=="/mcp") return plain("Not found",404);
 if(req.method!=="POST") return new Response(null,{status:405,headers:{Allow:"POST"}});
 if(!ctx.auth?.scope?.includes(SCOPE)||typeof ctx.props?.pat!=="string") return plain("Access denied",403);
 let rpc; try {let raw=await req.text(); if(raw.length>262144)return plain("Request too large",413);rpc=JSON.parse(raw);} catch{return jsonError(null,"Invalid JSON",400);}
 if(!rpc||Array.isArray(rpc)||rpc.jsonrpc!=="2.0") return jsonError(null,"Invalid request",400);
 if(!["initialize","ping","notifications/initialized","notifications/cancelled","tools/list","tools/call"].includes(rpc.method)) return jsonError(rpc.id,"Unsupported method");
 if(rpc.method==="tools/call"&&!TOOL_NAMES.has(rpc.params?.name))return jsonError(rpc.id,"Tool not allowed");
 const response=await upstream(env,ctx.props.pat,rpc);
 if(response.status===401) return new Response(null,{status:401,headers:{"WWW-Authenticate":`Bearer resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource/mcp", error="invalid_token"`,"Cache-Control":"no-store"}});
 if(rpc.method==="tools/list"&&response.ok) {
  const data=await response.json();if(Array.isArray(data.result?.tools))data.result.tools=data.result.tools.filter(t=>TOOL_NAMES.has(t.name));
  return Response.json(data,{headers:{"Cache-Control":"no-store"}});
 }
 return new Response(response.body,{status:response.status,headers:{"Content-Type":response.headers.get("Content-Type")||"application/json","Cache-Control":"no-store"}});
}};
const defaultHandler = {async fetch(req,env) {
 if(new URL(req.url).pathname!=="/authorize") return plain("Seeder private OAuth connector",404);
 const oauth=env.OAUTH_PROVIDER;
 try {
  if(req.method==="GET"){
   const auth=await oauth.parseAuthRequest(req);
   if(!validClient(auth)) return plain("Only the verified ChatGPT client is supported.",403);
   const details=await oauth.describeConsent(auth);
   const consent=await oauth.beginConsent(auth);
   consent.headers.set("Content-Type","text/html; charset=utf-8");
   consent.headers.set("Cache-Control","no-store");
   // Keep cross-origin referrers suppressed while preserving Origin on same-origin form POSTs.
   consent.headers.set("Referrer-Policy","same-origin");
   consent.headers.set("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
   return new Response(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connect Seeder</title><style>body{font:16px system-ui;max-width:33rem;margin:7vh auto;padding:1.5rem;color:#17212b}input{box-sizing:border-box;width:100%;padding:.75rem}button{padding:.7rem 1.2rem;margin-top:1rem}a{color:#165ea4}</style><h1>Connect Seeder to ChatGPT</h1><p>Client: <strong>${escape(details.clientName)}</strong> (${escape(details.clientDomain||CLIENT)})</p><p>Access is returned to <strong>${escape(details.redirectHost)}</strong>. This grants access to read projects and create or update tasks. Sharing, invitations and deletion are blocked.</p><p>Create a separate Read &amp; Write token in <a href="https://seeder.tuplad.workers.dev/settings/tokens" target="_blank" rel="noopener noreferrer">Seeder API tokens</a>, and paste it here. Do not use your password or your Claude token.</p><form method="post"><input type="hidden" name="handle" value="${escape(consent.handle)}"><label>Seeder API token<input name="pat" type="password" required autocomplete="off" maxlength="160"></label><button name="decision" value="approve">Authorize</button><button name="decision" value="deny" formnovalidate>Deny</button></form></html>`,{headers:consent.headers});
  }
  if(req.method!=="POST")return plain("Method not allowed",405);
  if(req.headers.get("Origin")!==ORIGIN)return plain("Invalid origin",403);
  const form=await req.formData();
  const handle=String(form.get("handle")||"");
  if(form.get("decision")!=="approve"){
   const denied=await oauth.denyConsent(req,handle);
   return callbackPage(denied.redirectTo,denied.headers);
  }
  const pat=String(form.get("pat")||"").trim();
  if(!/^seed_pat_[A-Za-z0-9_-]{32,100}$/.test(pat))return plain("Invalid Seeder token. Restart authorization.");
  const approved=await oauth.approveConsent(req,handle,{scope:[SCOPE]});
  if(!validClient(approved.request))return plain("Unapproved client",403);
  const test=await upstream(env,pat,{jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"whoami",arguments:{}}});
  if(!test.ok)return plain("Seeder refused the token. Restart authorization.",403);
  const data=await test.json();
  const identity=JSON.parse(data.result?.content?.[0]?.text||"null");
  if(!identity||identity.role!=="owner"||identity.scope!=="readwrite"||!identity.id)return plain("An owner Read & Write token is required. Restart authorization.",403);
  const {redirectTo}=await oauth.completeAuthorization({request:approved.request,userId:identity.id,metadata:{},scope:[SCOPE],props:{pat},revokeExistingGrants:true});
  return callbackPage(redirectTo,approved.headers);
 } catch {return plain("Authorization failed or expired. Start again from ChatGPT.",400);}
}};
export default new OAuthProvider({
 apiRoute:"/mcp",apiHandler,defaultHandler,authorizeEndpoint:"/authorize",tokenEndpoint:"/oauth/token",
 scopesSupported:[SCOPE],requiredScopes:[SCOPE],resourceMetadata:{resource:RESOURCE,authorization_servers:[ORIGIN]},
 clientIdMetadataDocumentEnabled:true,accessTokenTTL:3600,refreshTokenTTL:2592000
});
