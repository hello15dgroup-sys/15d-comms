export interface CommsEnv {
  CONVERSATION_ROOMS: DurableObjectNamespace;
  CALL_ROOMS: DurableObjectNamespace;
  SUPABASE_URL: string;
  SUPABASE_SERVICE_ROLE_KEY: string;
  COMMS_ISSUER_KEYS: string;
  COMMS_TICKET_SECRET: string;
  COMMS_PROVISIONING_KEYS: string;
  CLOUDFLARE_CALLS_APP_ID?: string;
  CLOUDFLARE_CALLS_APP_SECRET?: string;
  ALLOWED_ORIGINS?: string;
}

type Actor = {
  iss: string; sub: string; actor_type: "ICC" | "OCC" | "CLIENT" | "PROTOCOL";
  actor_id: string; org_id?: string; orm_identity?: string; aal?: string; exp: number; aud: "15d-comms";
};
type Principal = { iss: string; sub: string; actor_type?: Actor["actor_type"]; actor_id?: string; org_id?: string; orm_identity?: string; aal?: string; exp: number; aud: "15d-comms" };
 type Membership = {
  id: string; user_id: string; actor_type: string; actor_id: string; role: string;
  can_voice: boolean; can_video: boolean; can_screen_share: boolean; status: string;
};
type Conversation = {
  id: string; conversation_key: string; scope_type: string; scope_key: string;
  channel_type: string; status: string; mission_id?: string; orm_identity?: string;
};

const json = (body: unknown, status = 200, headers: HeadersInit = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json; charset=utf-8", ...headers } });
const fail = (status: number, code: string, message: string) => json({ success: false, error: { code, message } }, status, { "Access-Control-Allow-Origin": "*", "Vary": "Origin" });
const uuid = () => crypto.randomUUID();
const b64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
const decodeB64url = (value: string) => Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4)), c => c.charCodeAt(0));
const encoder = new TextEncoder();

async function hmac(secret: string, value: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(value)));
}
async function verifyJwt(token: string, env: CommsEnv): Promise<Actor | null> {
  try {
    const [head, body, sig] = token.split(".");
    if (!head || !body || !sig) return null;
    const payload = JSON.parse(new TextDecoder().decode(decodeB64url(body)));
    const header = JSON.parse(new TextDecoder().decode(decodeB64url(head)));
    if (header.alg !== "HS256" || payload.aud !== "15d-comms" || !payload.iss || !payload.sub) return null;
    const keys = JSON.parse(env.COMMS_ISSUER_KEYS) as Record<string, string>;
    const secret = keys[payload.iss];
    if (!secret || secret.length < 32) return null;
    const expected = await hmac(secret, head + "." + body);
    const actual = decodeB64url(sig);
    if (expected.length !== actual.length) return null;
    let diff = 0;
    for (let i = 0; i < expected.length; i++) diff |= expected[i] ^ actual[i];
    if (diff !== 0) return null;
    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== "number" || typeof payload.iat !== "number" || payload.exp <= now || payload.exp > now + 600 || payload.iat > now + 30 || payload.exp - payload.iat > 300) return null;
    const issuerType: Record<string, string> = { icc: "ICC", occ: "OCC", client: "CLIENT", protocol: "PROTOCOL" };
    if (issuerType[payload.iss] !== payload.actor_type || !payload.actor_id) return null;
    if (payload.actor_type === "ICC" && payload.aal !== "aal2") return null;
    return payload as Actor;
  } catch { return null; }
}
async function issueTicket(actor: Actor, conversationId: string, membershipId: string, secret: string) {
  const now = Math.floor(Date.now() / 1000);
  const payload = { ...actor, conversation_id: conversationId, membership_id: membershipId, purpose: "websocket", jti: uuid(), iat: now, exp: now + 30 };
  const head = b64url(encoder.encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const body = b64url(encoder.encode(JSON.stringify(payload)));
  return head + "." + body + "." + b64url(await hmac(secret, head + "." + body));
}
async function verifyTicket(ticket: string, secret: string) {
  try {
    const [head, body, sig] = ticket.split(".");
    if (!head || !body || !sig) return null;
    const expected = await hmac(secret, head + "." + body);
    const actual = decodeB64url(sig);
    if (expected.length !== actual.length) return null;
    let diff = 0; for (let i=0;i<expected.length;i++) diff |= expected[i] ^ actual[i];
    if (diff) return null;
    const header = JSON.parse(new TextDecoder().decode(decodeB64url(head)));
    const p = JSON.parse(new TextDecoder().decode(decodeB64url(body)));
    const now = Math.floor(Date.now()/1000);
    if (header.alg !== "HS256" || p.purpose !== "websocket" || p.aud !== "15d-comms" || typeof p.exp !== "number" || p.exp <= now || p.exp > now+60 || !p.jti) return null;
    return p;
  } catch { return null; }
}
function cors(request: Request, env: CommsEnv): Headers {
  const headers = new Headers({ "Vary": "Origin", "Access-Control-Allow-Methods": "GET,POST,PUT,OPTIONS", "Access-Control-Allow-Headers": "Authorization,Content-Type", "Access-Control-Max-Age": "600" });
  const origin = request.headers.get("Origin");
  const allowed = (env.ALLOWED_ORIGINS || "").split(",").map(v=>v.trim()).filter(Boolean);
  if (origin && allowed.includes(origin)) headers.set("Access-Control-Allow-Origin", origin);
  return headers;
}
async function supabaseRows<T>(env: CommsEnv, table: string, query: string): Promise<T[]> {
  const response = await fetch(`${env.SUPABASE_URL}/rest/v1/${table}?${query}`, {
    headers: { apikey: env.SUPABASE_SERVICE_ROLE_KEY, Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}` }
  });
  if (!response.ok) throw new Error(`Persistence lookup failed (${table}): ${response.status}`);
  return await response.json() as T[];
}
async function supabaseWrite(env: CommsEnv, table: string, query: string, method: string, body: unknown, prefer = "return=representation") {
  const response = await fetch(`${env.SUPABASE_URL}/rest/v1/${table}?${query}`, {
    method, headers: { apikey: env.SUPABASE_SERVICE_ROLE_KEY, Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`, "Content-Type": "application/json", Prefer: prefer },
    body: JSON.stringify(body)
  });
  if (!response.ok) throw new Error(`Persistence write failed (${table}): ${response.status} ${(await response.text()).slice(0,300)}`);
  return response.status === 204 || prefer.includes("return=minimal") ? [] : await response.json();
}
async function iccAuthorityActive(env:CommsEnv,userId:string):Promise<boolean>{
  const rows=await supabaseRows<any>(env,"icc_authority_principals",
    `select=authority_code&auth_user_id=eq.${encodeURIComponent(userId)}&authority_code=eq.STRATEGIC_AUTHORITY&status=eq.ACTIVE&limit=1`);
  return rows.length===1;
}
async function iccHasPermission(env:CommsEnv,userId:string,permission:string,regionId:string|null):Promise<boolean>{
  const response=await fetch(`${env.SUPABASE_URL}/rest/v1/rpc/icc_user_has_permission`,{
    method:"POST",
    headers:{apikey:env.SUPABASE_SERVICE_ROLE_KEY,Authorization:`Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,"Content-Type":"application/json"},
    body:JSON.stringify({p_user_id:userId,p_permission_code:permission,p_region_id:regionId})
  });
  if(!response.ok)throw new Error(`ICC permission lookup failed (${response.status}).`);
  return await response.json()===true;
}
async function iccHasAnyPermission(env:CommsEnv,userId:string,permission:string,regionIds:string[]):Promise<boolean>{
  const scopes:Array<string|null>=[null,...[...new Set(regionIds.filter(Boolean))]];
  const results=await Promise.all(scopes.map(regionId=>iccHasPermission(env,userId,permission,regionId)));
  return results.some(Boolean);
}
async function missionScopeRegions(env:CommsEnv,missionId:string,userId:string){
  const [missionRows,assignmentRows]=await Promise.all([
    supabaseRows<any>(env,"icc_mission_region_scopes",`select=region_id&mission_id=eq.${encodeURIComponent(missionId)}&status=eq.ACTIVE&limit=100`),
    supabaseRows<any>(env,"mission_staff_assignments",`select=region_id,assignment_type&mission_id=eq.${encodeURIComponent(missionId)}&staff_user_id=eq.${encodeURIComponent(userId)}&status=eq.ACTIVE&limit=100`)
  ]);
  const regions=[...new Set([...missionRows,...assignmentRows].map(row=>String(row.region_id||"")).filter(Boolean))];
  return {regions,assignments:assignmentRows};
}
async function operatorScopeRegions(env:CommsEnv,ormIdentity:string):Promise<string[]>{
  const operators=await supabaseRows<any>(env,"operators",`select=id,operator_id&operator_id=eq.${encodeURIComponent(ormIdentity)}&limit=1`);
  if(!operators.length)return [];
  const operator=operators[0];
  const entityIds=[String(operator.id||""),String(operator.operator_id||"")].filter(Boolean);
  const inValues=entityIds.filter(value=>/^[A-Za-z0-9_-]+$/.test(value)).map(value=>`"${value}"`).join(",");
  if(!inValues)return [];
  const now=encodeURIComponent(new Date().toISOString());
  const scopes=await supabaseRows<any>(env,"icc_entity_region_scopes",
    `select=region_id&entity_type=eq.OPERATOR&entity_id=in.(${inValues})&status=eq.ACTIVE&effective_from=lte.${now}&or=(effective_until.is.null,effective_until.gt.${now})&limit=100`);
  return [...new Set(scopes.map(row=>String(row.region_id||"")).filter(Boolean))];
}
async function iccCanReadScope(env:CommsEnv,principal:Principal,scopeType:string,scopeKey:string):Promise<boolean>{
  if(principal.actor_type!=="ICC"||principal.aal!=="aal2"||!principal.actor_id)return false;
  try{
    if(principal.actor_id==="STRATEGIC_AUTHORITY")return await iccAuthorityActive(env,principal.sub);
    if(scopeType==="MISSION"){
      const {regions,assignments}=await missionScopeRegions(env,scopeKey,principal.sub);
      if(await iccHasAnyPermission(env,principal.sub,"mission.read.global",regions))return true;
      if(regions.length&&await iccHasAnyPermission(env,principal.sub,"mission.read.region",regions))return true;
      if(assignments.length&&await iccHasAnyPermission(env,principal.sub,"mission.read.assigned",regions))return true;
      return false;
    }
    if(scopeType==="ORM"){
      if(await iccHasAnyPermission(env,principal.sub,"operator.read",[]))return true;
      const regions=await operatorScopeRegions(env,scopeKey);
      return regions.length>0&&await iccHasAnyPermission(env,principal.sub,"operator.read",regions);
    }
    return false;
  }catch(error){
    console.error("[15D Comms] ICC read-scope authorization failed closed.",error instanceof Error?error.message:"unknown error");
    return false;
  }
}
async function iccCanReadAudit(env:CommsEnv,principal:Principal,scopeType:string,scopeKey:string):Promise<boolean>{
  if(principal.actor_type!=="ICC"||principal.aal!=="aal2"||!principal.actor_id)return false;
  try{
    if(principal.actor_id==="STRATEGIC_AUTHORITY")return await iccAuthorityActive(env,principal.sub);
    if(scopeType==="MISSION"){
      const {regions,assignments}=await missionScopeRegions(env,scopeKey,principal.sub);
      return await iccHasAnyPermission(env,principal.sub,"audit.read",[...regions,...assignments.map(row=>String(row.region_id||""))]);
    }
    if(scopeType==="ORM"){
      const regions=await operatorScopeRegions(env,scopeKey);
      return await iccHasAnyPermission(env,principal.sub,"audit.read",regions);
    }
    return false;
  }catch(error){
    console.error("[15D Comms] ICC audit authorization failed closed.",error instanceof Error?error.message:"unknown error");
    return false;
  }
}
async function iccCanManageScope(env:CommsEnv,principal:Principal,scopeType:string,scopeKey:string):Promise<boolean>{
  if(principal.actor_type!=="ICC"||principal.aal!=="aal2"||!principal.actor_id)return false;
  try{
    if(principal.actor_id==="STRATEGIC_AUTHORITY")return await iccAuthorityActive(env,principal.sub);
    if(scopeType==="MISSION"){
      const {regions,assignments}=await missionScopeRegions(env,scopeKey,principal.sub);
      return await iccHasAnyPermission(env,principal.sub,"mission.disruption.manage",[...regions,...assignments.map(row=>String(row.region_id||""))]);
    }
    if(scopeType==="ORM"){
      const regions=await operatorScopeRegions(env,scopeKey);
      return await iccHasAnyPermission(env,principal.sub,"entity.region.manage",regions);
    }
    return false;
  }catch(error){
    console.error("[15D Comms] ICC moderation authorization failed closed.",error instanceof Error?error.message:"unknown error");
    return false;
  }
}
async function authenticate(request: Request, env: CommsEnv): Promise<Principal | null> {
  const header=request.headers.get("Authorization")||"";
  if(!header.startsWith("Bearer "))return null;
  const token=header.slice(7).trim();
  const signed=await verifyJwt(token,env);
  if(signed){
    if(signed.actor_type==="ICC"){
      if(signed.aal!=="aal2")return null;
      const staffRows=await supabaseRows<any>(env,"icc_staff",
        `select=id,account_status,employment_status&auth_user_id=eq.${encodeURIComponent(signed.sub)}&limit=1`);
      if(staffRows.length&&String(staffRows[0].id)===signed.actor_id&&staffRows[0].account_status==="ACTIVE"&&staffRows[0].employment_status==="ACTIVE")return signed;
      if(signed.actor_id==="STRATEGIC_AUTHORITY"&&await iccAuthorityActive(env,signed.sub))return signed;
      return null;
    }
    return signed;
  }
  try{
    const response=await fetch(`${env.SUPABASE_URL}/auth/v1/user`,{
      headers:{apikey:env.SUPABASE_SERVICE_ROLE_KEY,Authorization:`Bearer ${token}`}
    });
    if(!response.ok)return null;
    const user=await response.json() as any;
    if(!user?.id)return null;
    const userId=String(user.id);
    const claimsPart=token.split(".")[1];
    if(!claimsPart)return null;
    const claims=JSON.parse(new TextDecoder().decode(decodeB64url(claimsPart)));
    const staffRows=await supabaseRows<any>(env,"icc_staff",
      `select=id,account_status,employment_status&auth_user_id=eq.${encodeURIComponent(userId)}&limit=1`);
    if(staffRows.length&&staffRows[0].account_status==="ACTIVE"&&staffRows[0].employment_status==="ACTIVE"){
      if(claims.aal!=="aal2")return null;
      return {iss:"supabase",sub:userId,actor_type:"ICC",actor_id:String(staffRows[0].id),aal:"aal2",exp:Math.floor(Date.now()/1000)+600,aud:"15d-comms"};
    }
    if(claims.aal==="aal2"&&await iccAuthorityActive(env,userId)){
      return {iss:"supabase",sub:userId,actor_type:"ICC",actor_id:"STRATEGIC_AUTHORITY",aal:"aal2",exp:Math.floor(Date.now()/1000)+600,aud:"15d-comms"};
    }
    return {iss:"supabase",sub:userId,exp:Math.floor(Date.now()/1000)+600,aud:"15d-comms"};
  }catch{return null;}
}
async function getConversation(env: CommsEnv, id: string): Promise<Conversation | null> {
  const rows = await supabaseRows<Conversation>(env, "comms_conversations", `select=id,conversation_key,scope_type,scope_key,channel_type,status,mission_id,orm_identity&id=eq.${encodeURIComponent(id)}&limit=1`);
  return rows[0] || null;
}

/**
 * Resolve public conversation routes with both the conversation UUID and its
 * canonical scope in the database query. WebSocket handshakes carry the scope
 * in the URL because browser WebSocket constructors cannot set custom headers.
 */
async function getScopedConversation(env: CommsEnv, id: string, request: Request): Promise<Conversation | null> {
  if (!isUuid(id)) return null;
  const url = new URL(request.url);
  const missionHeader = request.headers.get("X-15D-Mission-ID") || "";
  const missionQuery = url.searchParams.get("mission_id") || "";
  const ormHeader = request.headers.get("X-15D-ORM-Identity") || "";
  const ormQuery = url.searchParams.get("orm_identity") || "";
  const missionId = missionHeader || missionQuery;
  const ormIdentity = ormHeader || ormQuery;
  if (Boolean(missionId) === Boolean(ormIdentity)) return null;
  if (missionHeader && missionQuery && missionHeader.toUpperCase() !== missionQuery.toUpperCase()) return null;
  if (ormHeader && ormQuery && ormHeader.toUpperCase() !== ormQuery.toUpperCase()) return null;
  if (missionId) {
    const canonical = missionId.toUpperCase();
    if (!validMissionId(canonical)) return null;
    const rows = await supabaseRows<Conversation>(env, "comms_conversations",
      `select=id,conversation_key,scope_type,scope_key,channel_type,status,mission_id,orm_identity&id=eq.${encodeURIComponent(id)}&scope_type=eq.MISSION&mission_id=eq.${encodeURIComponent(canonical)}&limit=1`);
    return rows[0] || null;
  }
  const canonical = ormIdentity.toUpperCase();
  if (!validOrmIdentity(canonical)) return null;
  const rows = await supabaseRows<Conversation>(env, "comms_conversations",
    `select=id,conversation_key,scope_type,scope_key,channel_type,status,mission_id,orm_identity&id=eq.${encodeURIComponent(id)}&scope_type=eq.ORM&orm_identity=eq.${encodeURIComponent(canonical)}&limit=1`);
  return rows[0] || null;
}
async function resolveMembership(env: CommsEnv, conversation: Conversation, principal: Principal): Promise<{membership:Membership;actor:Actor}|null> {
  const filters = [
    "select=id,user_id,actor_type,actor_id,role,can_voice,can_video,can_screen_share,status",
    `conversation_id=eq.${encodeURIComponent(conversation.id)}`,
    `user_id=eq.${encodeURIComponent(principal.sub)}`,
    "status=eq.ACTIVE","limit=2"
  ];
  if (principal.actor_type) filters.push(`actor_type=eq.${principal.actor_type}`);
  if (principal.actor_id) filters.push(`actor_id=eq.${encodeURIComponent(principal.actor_id)}`);
  const rows = await supabaseRows<Membership>(env,"comms_conversation_memberships",filters.join("&"));
  if (rows.length !== 1) return null;
  const membership = rows[0];
  if (conversation.scope_type === "ORM") {
    // ORM rooms are exclusively OCC↔ICC. OCC identity must match the
    // canonical permanent ORM number, never an organisation UUID.
    if (!["ICC", "OCC"].includes(membership.actor_type)) return null;
    if (membership.actor_type === "OCC" &&
      (principal.iss !== "occ" ||
       principal.actor_type !== "OCC" ||
       principal.orm_identity !== conversation.orm_identity)) return null;
    if (membership.actor_type === "ICC" &&
      principal.actor_type !== "ICC") return null;
  } else {
    // Mission rooms are never available to OCC. The allowed stakeholder pair
    // is fixed by channel; ICC may enter Client↔Protocol only as an audited
    // ICC_OVERSIGHT member.
    const allowed: Record<string, string[]> = {
      MISSION_CLIENT_PROTOCOL: ["CLIENT", "PROTOCOL", "ICC"],
      MISSION_ICC_PROTOCOL: ["ICC", "PROTOCOL"],
      MISSION_CLIENT_ICC: ["CLIENT", "ICC"]
    };
    if (!(allowed[conversation.channel_type] || []).includes(membership.actor_type)) return null;
    if (membership.actor_type === "OCC") return null;
    if (membership.actor_type === "ICC" &&
        conversation.channel_type === "MISSION_CLIENT_PROTOCOL" &&
        membership.role !== "ICC_OVERSIGHT") return null;
  }
  if(membership.actor_type==="ICC"&&!await iccCanReadScope(env,principal,conversation.scope_type,conversation.scope_key))return null;
  const actor: Actor = {
    iss: principal.iss, sub: principal.sub, actor_type: membership.actor_type as Actor["actor_type"],
    actor_id: membership.actor_id, org_id: principal.org_id,
    orm_identity: conversation.scope_type === "ORM" ? conversation.orm_identity : principal.orm_identity,
    aal: principal.aal,
    exp: principal.exp, aud: "15d-comms"
  };
  return { membership, actor };
}
function validMissionId(id: string) { return id === id.toUpperCase() && /^15D-(?:(?:SUB72|XPR|MTLEG)-)?[A-Z0-9]{3,24}$/.test(id); }
function validOrmIdentity(id: string) { return id === id.toUpperCase() && /^[A-Z0-9_-]{3,80}$/.test(id); }
function isUuid(id: string) { return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id); }

function conversationScopeMatches(request: Request, conversation: Conversation): boolean {
  const url = new URL(request.url);
  const missionHeader = request.headers.get("X-15D-Mission-ID") || "";
  const ormHeader = request.headers.get("X-15D-ORM-Identity") || "";
  const missionQuery = url.searchParams.get("mission_id") || "";
  const ormQuery = url.searchParams.get("orm_identity") || "";
  if (conversation.scope_type === "MISSION") {
    const supplied = [missionHeader, missionQuery].filter(Boolean);
    return supplied.length > 0 && supplied.every(value => value.toUpperCase() === conversation.mission_id) && !ormHeader && !ormQuery;
  }
  if (conversation.scope_type === "ORM") {
    const supplied = [ormHeader, ormQuery].filter(Boolean);
    return supplied.length > 0 && supplied.every(value => value.toUpperCase() === conversation.orm_identity) && !missionHeader && !missionQuery;
  }
  return false;
}
async function internalProvision(request: Request, env: CommsEnv): Promise<Response> {
  const issuer=request.headers.get("X-15D-Issuer")||"";
  let provisioningKeys:Record<string,string>={};
  try{provisioningKeys=JSON.parse(env.COMMS_PROVISIONING_KEYS||"{}");}catch{return fail(503,"PROVISIONING_KEYS_INVALID","Provisioning issuer keys are not configured correctly.");}
  const provisioningSecret=provisioningKeys[issuer];
  if(!["client","occ"].includes(issuer)||typeof provisioningSecret!=="string"||provisioningSecret.length<32)return fail(401,"PROVISIONING_ISSUER_INVALID","Provisioning issuer is not authorised.");
  const timestamp = request.headers.get("X-15D-Timestamp") || "";
  const signature = request.headers.get("X-15D-Signature") || "";
  const epoch = Number(timestamp);
  if (!Number.isFinite(epoch) || Math.abs(Date.now()/1000 - epoch) > 60) return fail(401,"PROVISIONING_TIMESTAMP_INVALID","Provisioning request expired.");
  const raw = await request.text();
  const expected = await hmac(provisioningSecret, issuer + "." + timestamp + "." + raw);
  let actual: Uint8Array; try { actual = decodeB64url(signature); } catch { return fail(401,"PROVISIONING_SIGNATURE_INVALID","Invalid provisioning signature."); }
  if (actual.length !== expected.length) return fail(401,"PROVISIONING_SIGNATURE_INVALID","Invalid provisioning signature.");
  let diff=0; for(let i=0;i<expected.length;i++) diff |= expected[i]^actual[i];
  if(diff) return fail(401,"PROVISIONING_SIGNATURE_INVALID","Invalid provisioning signature.");
  const payload = JSON.parse(raw);
  const { conversation_key, scope_type, scope_key, channel_type, memberships } = payload;
  const issuerMayProvision = issuer==="client"
    ? scope_type==="MISSION" && ["MISSION_ICC_PROTOCOL","MISSION_CLIENT_ICC","MISSION_CLIENT_PROTOCOL"].includes(channel_type)
    : issuer==="occ" ? scope_type==="ORM" && channel_type==="ORM_DIRECT" : false;
  if(!issuerMayProvision)return fail(403,"PROVISIONING_SCOPE_FORBIDDEN","This application issuer cannot provision the requested communications channel.");
  if (!Array.isArray(memberships) || memberships.length < (scope_type === "ORM" ? 1 : 2) || memberships.length > 100) return fail(400,"MEMBERSHIP_SET_INVALID","A mission conversation requires two participants; an ORM room requires at least one authorised OCC participant.");
  if (scope_type === "ORM") {
    if (!validOrmIdentity(scope_key) || channel_type !== "ORM_DIRECT" || conversation_key !== `orm:${scope_key}:icc-occ`) return fail(400,"ORM_SCOPE_INVALID","ORM conversation key does not match its canonical ORM identity.");
  } else if (scope_type === "MISSION") {
    if (!validMissionId(scope_key) || !["MISSION_ICC_PROTOCOL","MISSION_CLIENT_ICC","MISSION_CLIENT_PROTOCOL"].includes(channel_type) || conversation_key !== `mission:${scope_key}:${channel_type.toLowerCase().replace("mission_","").replaceAll("_","-")}`) return fail(400,"MISSION_SCOPE_INVALID","Mission conversation key or channel type is invalid.");
  } else return fail(400,"SCOPE_TYPE_INVALID","Unsupported conversation scope.");
  const requiredTypes = scope_type === "ORM" ? ["OCC"] :
    channel_type === "MISSION_ICC_PROTOCOL" ? ["ICC","PROTOCOL"] :
    channel_type === "MISSION_CLIENT_ICC" ? ["ICC","CLIENT"] :
    channel_type === "MISSION_CLIENT_PROTOCOL" ? ["CLIENT","PROTOCOL"] : [];
  for (const m of memberships) {
    if (!m.user_id || !m.actor_id || !requiredTypes.includes(m.actor_type) || typeof m.can_voice !== "boolean" || typeof m.can_video !== "boolean" || typeof m.can_screen_share !== "boolean") return fail(400,"PARTICIPANT_INVALID","Every participant must have a verified user, actor identity, role and explicit call capabilities.");
  }
  if (requiredTypes.some(type => !memberships.some((m:any) => m.actor_type === type))) return fail(400,"REQUIRED_STAKEHOLDER_MISSING","The channel is missing one or more required stakeholder types.");
  const missionId = scope_type === "MISSION" ? scope_key : null;
  const ormIdentity = scope_type === "ORM" ? scope_key : null;
  let conversationRows=await supabaseRows<Conversation>(env,"comms_conversations",`select=id,conversation_key,scope_type,scope_key,channel_type,mission_id,orm_identity,status&conversation_key=eq.${encodeURIComponent(conversation_key)}&limit=1`);
  let conversation=conversationRows[0];
  if(conversation?.status==="CLOSED")return fail(409,"CONVERSATION_CLOSED","ICC has permanently discontinued this conversation. Provisioning cannot reopen it.");
  if(!conversation){
    // Ignore duplicate inserts so a concurrent provision request cannot
    // overwrite a suspension or closure applied by ICC after the first read.
    await supabaseWrite(env,"comms_conversations","on_conflict=conversation_key","POST",{
      conversation_key,scope_type,scope_key,channel_type,mission_id:missionId,orm_identity:ormIdentity,status:"ACTIVE"
    },"resolution=ignore-duplicates,return=minimal");
    conversationRows=await supabaseRows<Conversation>(env,"comms_conversations",`select=id,conversation_key,scope_type,scope_key,channel_type,mission_id,orm_identity,status&conversation_key=eq.${encodeURIComponent(conversation_key)}&limit=1`);
    conversation=conversationRows[0];
  }
  if(!conversation?.id)return fail(500,"CONVERSATION_PROVISION_FAILED","Conversation record was not returned.");
  if(conversation.status==="CLOSED")return fail(409,"CONVERSATION_CLOSED","ICC has permanently discontinued this conversation. Provisioning cannot reopen it.");
  const rows = memberships.map((m:any)=>({conversation_id:conversation.id,user_id:m.user_id,actor_type:m.actor_type,actor_id:m.actor_id,role:m.role||"PARTICIPANT",can_voice:m.can_voice,can_video:m.can_video,can_screen_share:m.can_screen_share,status:"ACTIVE",revoked_at:null}));
  await supabaseWrite(env,"comms_conversation_memberships","on_conflict=conversation_id,user_id,actor_type,actor_id","POST",rows,"resolution=merge-duplicates,return=minimal");
  const existing=await supabaseRows<any>(env,"comms_conversation_memberships",`select=id,user_id,actor_type,actor_id,role&conversation_id=eq.${conversation.id}&status=eq.ACTIVE`);
  const desired=new Set(memberships.map((m:any)=>`${m.user_id}|${m.actor_type}|${m.actor_id}`));
  const revoked=existing.filter((m:any)=>{
    if(desired.has(`${m.user_id}|${m.actor_type}|${m.actor_id}`))return false;
    // Trusted provisioning reconciles the stakeholder pair, but must never
    // silently remove an ICC member who entered under the oversight workflow.
    if(m.actor_type==="ICC"&&m.role==="ICC_OVERSIGHT")return false;
    return true;
  });
  if(revoked.length){
    const ids=revoked.map((m:any)=>m.id).join(",");
    await supabaseWrite(env,"comms_conversation_memberships",`id=in.(${ids})`,"PATCH",{status:"REVOKED",revoked_at:new Date().toISOString()},"return=minimal");
  }
  return json({success:true,conversation_id:conversation.id,conversation_key,status:conversation.status,active_memberships:rows.length,revoked_memberships:revoked.length});
}
async function listConversations(env:CommsEnv,principal:Principal,filters:URLSearchParams){
  const rows=await supabaseRows<Membership & {conversation_id:string}>(env,"comms_conversation_memberships",`select=id,user_id,actor_type,actor_id,can_voice,can_video,can_screen_share,status,conversation_id&user_id=eq.${encodeURIComponent(principal.sub)}&status=eq.ACTIVE&limit=100`);
  const unique=[...new Map(rows.map(r=>[r.conversation_id,r])).values()];
  const conversations=await Promise.all(unique.map(async membership=>{
    const conversation=await getConversation(env,membership.conversation_id);
    if(!conversation)return null;
    if(filters.has("scope_type")&&conversation.scope_type!==filters.get("scope_type"))return null;
    if(filters.has("mission_id")&&conversation.mission_id!==filters.get("mission_id"))return null;
    if(filters.has("orm_identity")&&conversation.orm_identity!==filters.get("orm_identity"))return null;
    if(filters.has("channel_type")&&conversation.channel_type!==filters.get("channel_type"))return null;
    const resolved=await resolveMembership(env,conversation,principal);
    if(!resolved)return null;
    return {...conversation,membership:{id:resolved.membership.id,actor_type:resolved.actor.actor_type,actor_id:resolved.actor.actor_id,can_voice:resolved.membership.can_voice,can_video:resolved.membership.can_video,can_screen_share:resolved.membership.can_screen_share}};
  }));
  return conversations.filter(Boolean);
}
async function callsApi(env: CommsEnv, path: string, method: string, body?: unknown): Promise<any> {
  if (!env.CLOUDFLARE_CALLS_APP_ID || !env.CLOUDFLARE_CALLS_APP_SECRET) throw new Error("Cloudflare Realtime SFU is not configured.");
  const response = await fetch(`https://rtc.live.cloudflare.com/v1/apps/${env.CLOUDFLARE_CALLS_APP_ID}${path}`, {
    method, headers: { Authorization: `Bearer ${env.CLOUDFLARE_CALLS_APP_SECRET}`, ...(body === undefined ? {} : { "Content-Type":"application/json" }) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });
  const data = await response.json().catch(()=>({}));
  if (!response.ok) throw new Error(`Realtime SFU request failed: ${response.status} ${JSON.stringify(data).slice(0,300)}`);
  return data;
}
async function routeCall(request: Request, env: CommsEnv, principal: Principal, match: RegExpMatchArray): Promise<Response> {
  const callId=match[1], action=match[2];
  if(!isUuid(callId))return fail(400,"CALL_ID_INVALID","Call identifier is invalid.");
  const stub=env.CALL_ROOMS.get(env.CALL_ROOMS.idFromName(callId));
  const stateRes=await stub.fetch("https://call/state");
  if(!stateRes.ok)return fail(404,"CALL_NOT_FOUND","Call session was not found.");
  const state=await stateRes.json() as any;
  if(["ENDED","EXPIRED"].includes(state.status))return fail(409,"CALL_ENDED","This call has ended or expired.");
  const conversation=await getScopedConversation(env,state.conversation_id,request);
  if(!conversation||conversation.status!=="ACTIVE")return fail(404,"CONVERSATION_NOT_FOUND","Conversation is unavailable.");
  if(!conversationScopeMatches(request,conversation))return fail(400,"CONVERSATION_SCOPE_MISMATCH","The Mission ID or ORM identity header does not match this conversation.");
  const resolved=await resolveMembership(env,conversation,principal);
  if(!resolved)return fail(403,"CONVERSATION_ACCESS_DENIED","You are not an active participant in this conversation.");
  const {membership,actor}=resolved;
  if(action==="join"&&request.method==="POST"){
    if(!membership.can_voice)return fail(403,"CALL_NOT_PERMITTED","Voice calling is not permitted for this participant.");
    const joined=await stub.fetch("https://call/join",{method:"POST",body:JSON.stringify({user_id:actor.sub,actor_type:actor.actor_type,actor_id:actor.actor_id})});
    if(!joined.ok)return joined;
    const data=await joined.json() as any;
    await env.CONVERSATION_ROOMS.get(env.CONVERSATION_ROOMS.idFromName(conversation.conversation_key)).fetch("https://room/event",{method:"POST",body:JSON.stringify({type:"CALL_PARTICIPANT_JOINED",call_id:callId,actor_id:actor.actor_id,actor_type:actor.actor_type})});
    return json({success:true,call_id:callId,session_id:data.session_id,mode:state.mode});
  }
  const participant=(state.participants||[]).find((p:any)=>p.user_id===actor.sub&&!p.left_at);
  if(!participant)return fail(403,"CALL_PARTICIPANT_REQUIRED","Join the call before using its media session.");
  if(action==="publish"&&request.method==="POST"){
    const payload=await request.json() as any;
    if(payload.session_id!==participant.session_id||payload.sessionDescription?.type!=="offer"||typeof payload.sessionDescription?.sdp!=="string"||!Array.isArray(payload.tracks)||payload.tracks.length<1||payload.tracks.length>4)return fail(400,"PUBLISH_REQUEST_INVALID","Invalid media publication request.");
    for(const track of payload.tracks){
      const name=String(track.trackName||"");
      if(!["microphone","camera","screen","screen-audio"].includes(name)||track.location!=="local"||typeof track.mid!=="string")return fail(400,"TRACK_INVALID","Only approved local media tracks may be published.");
      if(name==="microphone"&&!membership.can_voice)return fail(403,"MICROPHONE_NOT_PERMITTED","Microphone use is not permitted.");
      if(name==="camera"&&(state.mode!=="video"||!membership.can_video))return fail(403,"CAMERA_NOT_PERMITTED","Camera use is not permitted.");
      if((name==="screen"||name==="screen-audio")&&(state.mode!=="video"||!membership.can_screen_share))return fail(403,"SCREEN_SHARE_NOT_PERMITTED","Screen sharing is not permitted.");
    }
    return stub.fetch("https://call/publish",{method:"POST",body:JSON.stringify({user_id:actor.sub,actor_id:actor.actor_id,session_id:participant.session_id,sessionDescription:payload.sessionDescription,tracks:payload.tracks})});
  }
  if(action==="unpublish"&&request.method==="POST"){
    const payload=await request.json() as any;
    if(payload.session_id!==participant.session_id||!["screen","camera","microphone","screen-audio"].includes(payload.track_name))return fail(400,"UNPUBLISH_INVALID","Invalid track closure request.");
    return stub.fetch("https://call/unpublish",{method:"POST",body:JSON.stringify({user_id:actor.sub,session_id:participant.session_id,track_name:payload.track_name})});
  }
  if(action==="publications"&&request.method==="GET")return stub.fetch("https://call/publications");
  if(action==="subscribe"&&request.method==="POST"){
    const payload=await request.json() as any;
    if(payload.session_id!==participant.session_id||!Array.isArray(payload.publication_ids)||payload.publication_ids.length>20)return fail(400,"SUBSCRIPTION_INVALID","Invalid subscription request.");
    return stub.fetch("https://call/subscribe",{method:"POST",body:JSON.stringify({user_id:actor.sub,session_id:participant.session_id,publication_ids:payload.publication_ids})});
  }
  if(action==="renegotiate"&&request.method==="PUT"){
    const payload=await request.json() as any;
    if(payload.session_id!==participant.session_id||payload.sessionDescription?.type!=="answer"||typeof payload.sessionDescription?.sdp!=="string")return fail(400,"RENEGOTIATION_INVALID","A valid SDP answer for your own session is required.");
    return stub.fetch("https://call/renegotiate",{method:"PUT",body:JSON.stringify({user_id:actor.sub,session_id:participant.session_id,sessionDescription:payload.sessionDescription})});
  }
  if(action==="leave"&&request.method==="POST"){
    const result=await stub.fetch("https://call/leave",{method:"POST",body:JSON.stringify({user_id:actor.sub})});
    await env.CONVERSATION_ROOMS.get(env.CONVERSATION_ROOMS.idFromName(conversation.conversation_key)).fetch("https://room/event",{method:"POST",body:JSON.stringify({type:"CALL_PARTICIPANT_LEFT",call_id:callId,actor_id:actor.actor_id})});
    return result;
  }
  return fail(404,"CALL_ACTION_NOT_FOUND","Call action was not found.");
}

export class ConversationRoomDO implements DurableObject {
  private state: DurableObjectState; private env: CommsEnv;
  constructor(state: DurableObjectState, env: CommsEnv) {
    this.state=state; this.env=env;
    this.state.blockConcurrencyWhile(async()=>{
      this.state.storage.sql.exec(`CREATE TABLE IF NOT EXISTS messages (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, client_message_id TEXT NOT NULL,
        conversation_id TEXT NOT NULL, user_id TEXT NOT NULL, actor_type TEXT NOT NULL, actor_id TEXT NOT NULL,
        body TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(conversation_id,user_id,client_message_id)
      )`);
      this.state.storage.sql.exec("CREATE INDEX IF NOT EXISTS messages_created_idx ON messages(created_at DESC)");
      this.state.storage.sql.exec("CREATE TABLE IF NOT EXISTS used_tickets (jti TEXT PRIMARY KEY, used_at TEXT NOT NULL)");
      this.state.storage.sql.exec("CREATE TABLE IF NOT EXISTS conversation_events (seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE, event_type TEXT NOT NULL, payload TEXT NOT NULL, created_at TEXT NOT NULL)");
    });
  }
  async fetch(request: Request): Promise<Response> {
    const url=new URL(request.url);
    if(url.pathname==="/socket" && request.headers.get("Upgrade")==="websocket"){
      const actor=JSON.parse(request.headers.get("X-15D-Actor-Context")||"null");
      const conversationId=request.headers.get("X-15D-Conversation-ID")||"";
      if(!actor?.sub||!conversationId||!actor.jti) return fail(401,"SOCKET_CONTEXT_MISSING","Authenticated socket context is required.");
      this.state.storage.sql.exec("DELETE FROM used_tickets WHERE used_at < datetime('now','-1 day')");
      const ticketUse=this.state.storage.sql.exec("INSERT OR IGNORE INTO used_tickets (jti,used_at) VALUES (?,?)",actor.jti,new Date().toISOString());
      if(ticketUse.rowsWritten!==1) return fail(401,"SOCKET_TICKET_REPLAYED","Socket ticket has already been used.");
      const pair=new WebSocketPair(); const [client,server]=Object.values(pair);
      this.state.acceptWebSocket(server);
      server.serializeAttachment({actor,conversation_id:conversationId});
      server.send(JSON.stringify({type:"CONNECTED",conversation_id:conversationId}));
      return new Response(null,{status:101,webSocket:client});
    }
    if(url.pathname==="/history"){
      const conversationId=url.searchParams.get("conversation_id")||request.headers.get("X-15D-Conversation-ID")||"";
      if(!isUuid(conversationId)) return fail(400,"CONVERSATION_SCOPE_REQUIRED","A valid conversation UUID is required for Durable Object history.");
      const limit=Math.max(1,Math.min(100,Number(url.searchParams.get("limit")||50)));
      const before=Number(url.searchParams.get("before")||Number.MAX_SAFE_INTEGER);
      const rows=this.state.storage.sql.exec("SELECT seq,id,client_message_id,user_id,actor_type,actor_id,body,created_at FROM messages WHERE conversation_id=? AND seq < ? ORDER BY seq DESC LIMIT ?",conversationId,before,limit).toArray().reverse();
      return json({success:true,messages:rows});
    }
    if(url.pathname==="/event" && request.method==="POST"){
      const event=await request.json() as any;
      const payload=JSON.stringify({type:"EVENT",event});
      for(const ws of this.state.getWebSockets()) { try { ws.send(payload); } catch {} }
      return json({success:true});
    }
    if(url.pathname==="/moderate" && request.method==="POST"){
      const moderation=await request.json() as any;
      const status=String(moderation.status||"");
      if(!["ACTIVE","SUSPENDED","CLOSED"].includes(status))return fail(400,"MODERATION_STATUS_INVALID","Invalid conversation status.");
      const payload=JSON.stringify({type:"CONVERSATION_STATUS_CHANGED",status,action:moderation.action,reason:moderation.reason});
      for(const ws of this.state.getWebSockets()){
        try{ws.send(payload);if(status!=="ACTIVE")ws.close(4403,status==="CLOSED"?"Conversation closed":"Conversation suspended");}catch{}
      }
      return json({success:true,status});
    }
    return fail(404,"ROOM_ROUTE_NOT_FOUND","Conversation room route not found.");
  }
  async webSocketMessage(ws: WebSocket, message: string|ArrayBuffer) {
    const attachment=ws.deserializeAttachment() as any;
    if(!attachment?.actor||!attachment.conversation_id) { ws.close(4401,"Session context unavailable"); return; }
    if(typeof message!=="string"||message.length>12000) { ws.send(JSON.stringify({type:"ERROR",code:"MESSAGE_INVALID"})); return; }
    let data:any; try{data=JSON.parse(message)}catch{ws.send(JSON.stringify({type:"ERROR",code:"INVALID_JSON"}));return;}
    if(data.type!=="message"||typeof data.text!=="string"||!data.text.trim()||data.text.length>8000||typeof data.client_message_id!=="string"||data.client_message_id.length>100) {
      ws.send(JSON.stringify({type:"ERROR",code:"MESSAGE_INVALID"})); return;
    }
    if(attachment.actor.exp<=Math.floor(Date.now()/1000)) { ws.close(4401,"Session expired"); return; }
    const conversation=await getConversation(this.env,attachment.conversation_id).catch(()=>null);
    if(!conversation||conversation.status!=="ACTIVE"){ws.close(4403,"Conversation is not active");return;}
    const membership=await supabaseRows<Membership>(this.env,"comms_conversation_memberships",`select=id,status&conversation_id=eq.${encodeURIComponent(attachment.conversation_id)}&user_id=eq.${encodeURIComponent(attachment.actor.sub)}&actor_type=eq.${attachment.actor.actor_type}&actor_id=eq.${encodeURIComponent(attachment.actor.actor_id)}&status=eq.ACTIVE&limit=1`).catch(()=>[]);
    if(!membership.length){ws.close(4403,"Membership revoked");return;}
    // ICC permissions can be revoked while a socket is open. Re-check the
    // authoritative role and jurisdiction on each ICC message, not just at
    // ticket issuance and socket handshake.
    if(attachment.actor.actor_type==="ICC"&&!await iccCanReadScope(this.env,attachment.actor,conversation.scope_type,conversation.scope_key)){
      ws.close(4403,"ICC scope permission revoked");return;
    }
    if(data.type==="typing") {
      this.broadcast({type:"TYPING",actor_id:attachment.actor.actor_id,actor_type:attachment.actor.actor_type,active:Boolean(data.active)},ws); return;
    }
    const id=uuid(), createdAt=new Date().toISOString();
    this.state.storage.sql.exec("INSERT OR IGNORE INTO messages (id,client_message_id,conversation_id,user_id,actor_type,actor_id,body,created_at) VALUES (?,?,?,?,?,?,?,?)",id,data.client_message_id,attachment.conversation_id,attachment.actor.sub,attachment.actor.actor_type,attachment.actor.actor_id,data.text.trim(),createdAt);
    const saved=this.state.storage.sql.exec("SELECT seq,id,client_message_id,user_id,actor_type,actor_id,body,created_at FROM messages WHERE conversation_id=? AND user_id=? AND client_message_id=? LIMIT 1",attachment.conversation_id,attachment.actor.sub,data.client_message_id).toArray()[0];
    if(saved) this.broadcast({type:"MESSAGE",message:saved});
    ws.send(JSON.stringify({type:"ACK",client_message_id:data.client_message_id,message_id:saved?.id,seq:saved?.seq}));
  }
  async webSocketClose(_ws:WebSocket,_code:number,_reason:string) { /* Hibernating socket already closed by the runtime. */ }
  async webSocketError(ws:WebSocket) { try{ws.close(1011,"Connection error")}catch{} }
  private broadcast(payload:unknown,exclude?:WebSocket){const encoded=JSON.stringify(payload);for(const ws of this.state.getWebSockets()){if(ws===exclude)continue;try{ws.send(encoded)}catch{}}}
}

export class CallSessionDO implements DurableObject {
  private state:DurableObjectState;
  private env:CommsEnv;
  private queue:Promise<void>=Promise.resolve();
  constructor(state:DurableObjectState,env:CommsEnv){
    this.state=state;this.env=env;
    this.state.blockConcurrencyWhile(async()=>{
      this.state.storage.sql.exec(`CREATE TABLE IF NOT EXISTS call_state (id INTEGER PRIMARY KEY CHECK(id=1),call_id TEXT NOT NULL,conversation_id TEXT NOT NULL,mode TEXT NOT NULL,status TEXT NOT NULL,created_by TEXT NOT NULL,created_at TEXT NOT NULL,ended_at TEXT)`);
      this.state.storage.sql.exec(`CREATE TABLE IF NOT EXISTS participants (user_id TEXT PRIMARY KEY,actor_type TEXT NOT NULL,actor_id TEXT NOT NULL,session_id TEXT NOT NULL,joined_at TEXT NOT NULL,left_at TEXT)`);
      this.state.storage.sql.exec(`CREATE TABLE IF NOT EXISTS publications (id TEXT PRIMARY KEY,session_id TEXT NOT NULL,track_name TEXT NOT NULL,kind TEXT NOT NULL,actor_id TEXT NOT NULL,mid TEXT NOT NULL,UNIQUE(session_id,track_name))`);
    });
  }
  private serial<T>(work:()=>Promise<T>):Promise<T>{
    const result=this.queue.then(work,work);
    this.queue=result.then(()=>undefined,()=>undefined);
    return result;
  }
  async fetch(request:Request):Promise<Response>{
    return this.serial(()=>this.handle(request));
  }
  async alarm():Promise<void>{
    const call=this.state.storage.sql.exec("SELECT status FROM call_state WHERE id=1").toArray()[0] as any;
    if(call?.status==="RINGING")this.state.storage.sql.exec("UPDATE call_state SET status='EXPIRED',ended_at=? WHERE id=1",new Date().toISOString());
  }
  private async handle(request:Request):Promise<Response>{
    const url=new URL(request.url);
    if(url.pathname==="/init"&&request.method==="POST"){
      const p=await request.json() as any;
      if(!p.call_id||!p.conversation_id||!["audio","video"].includes(p.mode))return fail(400,"CALL_INIT_INVALID","Invalid call initialization.");
      this.state.storage.sql.exec("INSERT OR IGNORE INTO call_state (id,call_id,conversation_id,mode,status,created_by,created_at) VALUES (1,?,?,?,?,?,?)",p.call_id,p.conversation_id,p.mode,"RINGING",p.created_by,new Date().toISOString());
      await this.state.storage.setAlarm(Date.now()+60_000);
      return json({success:true});
    }
    if(url.pathname==="/state"){
      const call=this.state.storage.sql.exec("SELECT * FROM call_state WHERE id=1").toArray()[0];
      if(!call)return fail(404,"CALL_NOT_FOUND","Call not found.");
      return json({...call,participants:this.state.storage.sql.exec("SELECT * FROM participants").toArray(),publications:this.state.storage.sql.exec("SELECT * FROM publications").toArray()});
    }
    if(url.pathname==="/join"&&request.method==="POST"){
      const p=await request.json() as any;
      const existing=this.state.storage.sql.exec("SELECT session_id FROM participants WHERE user_id=? AND left_at IS NULL",p.user_id).toArray()[0];
      if(existing)return json({success:true,session_id:(existing as any).session_id,reused:true});
      const created=await callsApi(this.env,"/sessions/new","POST");
      if(!created.sessionId)return fail(502,"SFU_SESSION_FAILED","Media session could not be created.");
      this.state.storage.sql.exec("INSERT INTO participants (user_id,actor_type,actor_id,session_id,joined_at,left_at) VALUES (?,?,?,?,?,NULL) ON CONFLICT(user_id) DO UPDATE SET actor_type=excluded.actor_type,actor_id=excluded.actor_id,session_id=excluded.session_id,joined_at=excluded.joined_at,left_at=NULL",p.user_id,p.actor_type,p.actor_id,created.sessionId,new Date().toISOString());
      this.state.storage.sql.exec("UPDATE call_state SET status='ACTIVE' WHERE id=1");
      await this.state.storage.deleteAlarm();
      return json({success:true,session_id:created.sessionId});
    }
    if(url.pathname==="/publish"&&request.method==="POST"){
      const p=await request.json() as any;
      const participant=this.state.storage.sql.exec("SELECT user_id FROM participants WHERE user_id=? AND session_id=? AND left_at IS NULL",p.user_id,p.session_id).toArray()[0];
      if(!participant)return fail(403,"CALL_SESSION_OWNER_INVALID","Session does not belong to this participant.");
      const result=await callsApi(this.env,`/sessions/${encodeURIComponent(p.session_id)}/tracks/new`,"POST",{sessionDescription:p.sessionDescription,tracks:p.tracks.map((t:any)=>({location:"local",mid:t.mid,trackName:t.trackName}))});
      const publications=(result.tracks||[]).filter((t:any)=>!t.errorCode).map((t:any)=>{const requested=p.tracks.find((x:any)=>x.mid===t.mid)||p.tracks[0];const name=t.trackName||requested.trackName;return {track_name:name,kind:["microphone","screen-audio"].includes(name)?"audio":"video",mid:t.mid||requested.mid};});
      for(const item of publications){
        if(!item.mid)continue;
        this.state.storage.sql.exec("INSERT OR REPLACE INTO publications (id,session_id,track_name,kind,actor_id,mid) VALUES (?,?,?,?,?,?)",uuid(),p.session_id,item.track_name,item.kind,p.actor_id||"",item.mid);
      }
      return json({success:true,...result});
    }
    if(url.pathname==="/unpublish"&&request.method==="POST"){
      const p=await request.json() as any;
      const participant=this.state.storage.sql.exec("SELECT user_id FROM participants WHERE user_id=? AND session_id=? AND left_at IS NULL",p.user_id,p.session_id).toArray()[0];
      if(!participant)return fail(403,"CALL_SESSION_OWNER_INVALID","Session does not belong to this participant.");
      const publication=this.state.storage.sql.exec("SELECT mid FROM publications WHERE session_id=? AND track_name=?",p.session_id,p.track_name).toArray()[0] as any;
      if(!publication)return json({success:true,already_closed:true});
      const result=await callsApi(this.env,`/sessions/${encodeURIComponent(p.session_id)}/tracks/close`,"PUT",{tracks:[{mid:publication.mid}],force:true});
      this.state.storage.sql.exec("DELETE FROM publications WHERE session_id=? AND track_name=?",p.session_id,p.track_name);
      return json({success:true,...result});
    }
    if(url.pathname==="/subscribe"&&request.method==="POST"){
      const p=await request.json() as any;
      const participant=this.state.storage.sql.exec("SELECT user_id FROM participants WHERE user_id=? AND session_id=? AND left_at IS NULL",p.user_id,p.session_id).toArray()[0];
      if(!participant)return fail(403,"CALL_SESSION_OWNER_INVALID","Session does not belong to this participant.");
      const all=this.state.storage.sql.exec("SELECT * FROM publications").toArray() as any[];
      const wanted=all.filter(pub=>p.publication_ids.includes(pub.id));
      if(wanted.length!==p.publication_ids.length)return fail(403,"PUBLICATION_NOT_AVAILABLE","One or more requested publications are unavailable.");
      const tracks=wanted.map(pub=>({location:"remote",sessionId:pub.session_id,trackName:pub.track_name}));
      const result=await callsApi(this.env,`/sessions/${encodeURIComponent(p.session_id)}/tracks/new`,"POST",{tracks});
      return json({success:true,...result});
    }
    if(url.pathname==="/renegotiate"&&request.method==="PUT"){
      const p=await request.json() as any;
      const participant=this.state.storage.sql.exec("SELECT user_id FROM participants WHERE user_id=? AND session_id=? AND left_at IS NULL",p.user_id,p.session_id).toArray()[0];
      if(!participant)return fail(403,"CALL_SESSION_OWNER_INVALID","Session does not belong to this participant.");
      const result=await callsApi(this.env,`/sessions/${encodeURIComponent(p.session_id)}/renegotiate`,"PUT",{sessionDescription:p.sessionDescription});
      return json({success:true,...result});
    }
    if(url.pathname==="/publications"){
      return json({success:true,publications:this.state.storage.sql.exec("SELECT * FROM publications").toArray()});
    }
    if(url.pathname==="/leave"&&request.method==="POST"){
      const p=await request.json() as any;
      const participant=this.state.storage.sql.exec("SELECT session_id FROM participants WHERE user_id=? AND left_at IS NULL",p.user_id).toArray()[0] as any;
      if(!participant)return json({success:true,already_left:true});
      try{
        const info=await callsApi(this.env,`/sessions/${encodeURIComponent(participant.session_id)}`,"GET");
        const tracks=(info.tracks||[]).filter((t:any)=>t.mid!==undefined);
        if(tracks.length)await callsApi(this.env,`/sessions/${encodeURIComponent(participant.session_id)}/tracks/close`,"PUT",{tracks:tracks.map((t:any)=>({mid:t.mid})),force:true});
      }catch{/* SFU reclaims the session after the PeerConnection closes. */}
      this.state.storage.sql.exec("UPDATE participants SET left_at=? WHERE user_id=?",new Date().toISOString(),p.user_id);
      this.state.storage.sql.exec("DELETE FROM publications WHERE session_id=?",participant.session_id);
      const remaining=this.state.storage.sql.exec("SELECT COUNT(*) AS n FROM participants WHERE left_at IS NULL").toArray()[0] as any;
      if(Number(remaining?.n||0)===0)this.state.storage.sql.exec("UPDATE call_state SET status='ENDED',ended_at=? WHERE id=1",new Date().toISOString());
      return json({success:true});
    }
    return fail(404,"CALL_ROOM_ROUTE_NOT_FOUND","Call room route not found.");
  }
}

export default {
  async fetch(request:Request,env:CommsEnv):Promise<Response>{
    const headers=cors(request,env);
    if(request.method==="OPTIONS")return new Response(null,{status:204,headers});
    const origin=request.headers.get("Origin");
    if(origin&&headers.get("Access-Control-Allow-Origin")!==origin)return fail(403,"ORIGIN_NOT_ALLOWED","Origin is not allowed.");
    const url=new URL(request.url);
    if(url.pathname==="/health")return json({success:true,service:"15D communications",status:"ready"},200,headers);
    if(url.pathname==="/v1/internal/conversations/provision"&&request.method==="POST")return internalProvision(request,env);
    if(url.pathname==="/v1/oversight/audit"&&request.method==="GET"){
      const principal=await authenticate(request,env);
      if(!principal)return fail(401,"AUTHENTICATION_REQUIRED","Valid application session required.");
      if(principal.actor_type!=="ICC"||principal.aal!=="aal2"||!principal.actor_id)return fail(403,"ICC_OVERSIGHT_REQUIRED","Active ICC staff with AAL2 is required.");
      const missionId=url.searchParams.get("mission_id")||"";
      const ormIdentity=url.searchParams.get("orm_identity")||"";
      if(Boolean(missionId)===Boolean(ormIdentity))return fail(400,"OVERSIGHT_SCOPE_REQUIRED","Provide exactly one canonical mission_id or orm_identity.");
      if(missionId&&!validMissionId(missionId))return fail(400,"MISSION_ID_INVALID","Mission ID is not canonical.");
      if(ormIdentity&&!validOrmIdentity(ormIdentity))return fail(400,"ORM_IDENTITY_INVALID","ORM identity is not canonical.");
      if(missionId&&request.headers.get("X-15D-Mission-ID")?.toUpperCase()!==missionId)return fail(400,"MISSION_SCOPE_HEADER_REQUIRED","X-15D-Mission-ID must match the mission_id query.");
      if(ormIdentity&&request.headers.get("X-15D-ORM-Identity")?.toUpperCase()!==ormIdentity)return fail(400,"ORM_SCOPE_HEADER_REQUIRED","X-15D-ORM-Identity must match the orm_identity query.");
      const scopeType=missionId?"MISSION":"ORM";
      const scopeKey=missionId||ormIdentity;
      if(!await iccCanReadAudit(env,principal,scopeType,scopeKey))return fail(403,"ICC_AUDIT_SCOPE_DENIED","Your ICC role is not authorised to read communications audit history for this scope.");
      const scopeFilter=missionId?`mission_id=eq.${encodeURIComponent(missionId)}`:`orm_identity=eq.${encodeURIComponent(ormIdentity)}`;
      const audit=await supabaseRows<any>(env,"comms_conversation_audit",
        `select=id,conversation_id,mission_id,orm_identity,action,actor_user_id,actor_staff_id,reason,metadata,created_at&${scopeFilter}&order=created_at.desc&limit=100`);
      return json({success:true,audit},200,headers);
    }
    if(url.pathname==="/v1/oversight/conversations"&&request.method==="GET"){
      const principal=await authenticate(request,env);
      if(!principal)return fail(401,"AUTHENTICATION_REQUIRED","Valid application session required.");
      if(principal.actor_type!=="ICC"||principal.aal!=="aal2"||!principal.actor_id)return fail(403,"ICC_OVERSIGHT_REQUIRED","Active ICC staff with AAL2 is required.");
      const missionId=url.searchParams.get("mission_id")||"";
      const ormIdentity=url.searchParams.get("orm_identity")||"";
      const scopeTypeOnly=url.searchParams.get("scope_type")||"";
      if(!missionId&&!ormIdentity&&scopeTypeOnly==="ORM"){
        // The ICC inbox can discover every ORM room within the caller's
        // authorised scope. Each result is independently permission-checked;
        // this does not grant a regional operator global visibility.
        const candidates=await supabaseRows<any>(env,"comms_conversations",
          "select=id,conversation_key,scope_type,scope_key,channel_type,status,mission_id,orm_identity,created_at,updated_at&scope_type=eq.ORM&order=updated_at.desc&limit=100");
        const conversations=[];
        for(const candidate of candidates){
          if(await iccCanReadScope(env,principal,"ORM",String(candidate.orm_identity||candidate.scope_key||""))){
            conversations.push(candidate);
          }
        }
        return json({success:true,conversations},200,headers);
      }
      if(Boolean(missionId)===Boolean(ormIdentity))return fail(400,"OVERSIGHT_SCOPE_REQUIRED","Provide exactly one canonical mission_id or orm_identity, or request scope_type=ORM for authorised ORM inbox discovery.");
      if(scopeTypeOnly)return fail(400,"OVERSIGHT_SCOPE_INVALID","Only scope_type=ORM is supported for inbox discovery.");
      if(missionId&&!validMissionId(missionId))return fail(400,"MISSION_ID_INVALID","Mission ID is not canonical.");
      if(ormIdentity&&!validOrmIdentity(ormIdentity))return fail(400,"ORM_IDENTITY_INVALID","ORM identity is not canonical.");
      if(missionId&&request.headers.get("X-15D-Mission-ID")?.toUpperCase()!==missionId)return fail(400,"MISSION_SCOPE_HEADER_REQUIRED","X-15D-Mission-ID must match the mission_id query.");
      if(ormIdentity&&request.headers.get("X-15D-ORM-Identity")?.toUpperCase()!==ormIdentity)return fail(400,"ORM_SCOPE_HEADER_REQUIRED","X-15D-ORM-Identity must match the orm_identity query.");
      const scopeType=missionId?"MISSION":"ORM";
      const scopeKey=missionId||ormIdentity;
      if(!await iccCanReadScope(env,principal,scopeType,scopeKey))return fail(403,"ICC_OVERSIGHT_SCOPE_DENIED","Your ICC role is not authorised to view conversations in this scope.");
      const scopeFilter=missionId?`scope_type=eq.MISSION&mission_id=eq.${encodeURIComponent(missionId)}`:`scope_type=eq.ORM&orm_identity=eq.${encodeURIComponent(ormIdentity)}`;
      const conversations=await supabaseRows<any>(env,"comms_conversations",
        `select=id,conversation_key,scope_type,scope_key,channel_type,status,mission_id,orm_identity,created_at,updated_at&${scopeFilter}&limit=20`);
      return json({success:true,conversations},200,headers);
    }
    const oversightMatch=url.pathname.match(/^\/v1\/oversight\/conversations\/([0-9a-f-]+)\/(enter|status)$/i);
    if(oversightMatch){
      const principal=await authenticate(request,env);
      if(!principal)return fail(401,"AUTHENTICATION_REQUIRED","Valid application session required.");
      if(principal.actor_type!=="ICC"||principal.aal!=="aal2"||!principal.actor_id)return fail(403,"ICC_OVERSIGHT_REQUIRED","Active ICC staff with AAL2 is required.");
      if(!isUuid(oversightMatch[1]))return fail(400,"CONVERSATION_ID_INVALID","Conversation ID must be a UUID.");
      const conversation=await getScopedConversation(env,oversightMatch[1],request);
      if(!conversation||!["MISSION","ORM"].includes(conversation.scope_type))return fail(404,"CONVERSATION_NOT_FOUND","Conversation not found.");
      if(!conversationScopeMatches(request,conversation))return fail(400,"CONVERSATION_SCOPE_MISMATCH","Provide the matching Mission ID or ORM identity header.");
      if(oversightMatch[2]==="enter"&&!await iccCanReadScope(env,principal,conversation.scope_type,conversation.scope_key))return fail(403,"ICC_OVERSIGHT_SCOPE_DENIED","Your ICC role is not authorised to enter this conversation.");
      if(oversightMatch[2]==="status"&&!await iccCanManageScope(env,principal,conversation.scope_type,conversation.scope_key))return fail(403,"ICC_MODERATION_SCOPE_DENIED","Your ICC role is not authorised to suspend, resume or discontinue this conversation.");
      if(oversightMatch[2]==="enter"&&request.method==="POST"){
        const memberRows=await supabaseRows<any>(env,"comms_conversation_memberships",
          `select=id,status&conversation_id=eq.${conversation.id}&user_id=eq.${encodeURIComponent(principal.sub)}&actor_type=eq.ICC&actor_id=eq.${encodeURIComponent(principal.actor_id)}&limit=1`);
        if(!memberRows.length){
          await supabaseWrite(env,"comms_conversation_memberships","on_conflict=conversation_id,user_id,actor_type,actor_id","POST",[{
            conversation_id:conversation.id,user_id:principal.sub,actor_type:"ICC",actor_id:principal.actor_id,
            role:"ICC_OVERSIGHT",can_voice:false,can_video:false,can_screen_share:false,status:"ACTIVE",revoked_at:null
          }],"resolution=merge-duplicates,return=minimal");
        } else if(memberRows[0].status!=="ACTIVE"){
          await supabaseWrite(env,"comms_conversation_memberships",`id=eq.${memberRows[0].id}`,"PATCH",{status:"ACTIVE",revoked_at:null,role:"ICC_OVERSIGHT"},"return=minimal");
        }
        await supabaseWrite(env,"comms_conversation_audit","","POST",{
          conversation_id:conversation.id,mission_id:conversation.mission_id||null,orm_identity:conversation.orm_identity||null,
          action:"ICC_ENTERED",actor_user_id:principal.sub,actor_staff_id:principal.actor_id,
          reason:"ICC entered the conversation for oversight.",metadata:{channel_type:conversation.channel_type,scope_type:conversation.scope_type}
        },"return=minimal");
        return json({success:true,conversation_id:conversation.id,role:"ICC_OVERSIGHT"},200,headers);
      }
      if(oversightMatch[2]==="status"&&request.method==="POST"){
        const body=await request.json() as any;
        const action=String(body.action||"").toUpperCase();
        const reason=String(body.reason||"").trim();
        if(!["SUSPEND","RESUME","CLOSE"].includes(action)||reason.length<8||reason.length>500)return fail(400,"OVERSIGHT_ACTION_INVALID","Provide SUSPEND, RESUME or CLOSE and an 8–500 character reason.");
        const nextStatus=action==="SUSPEND"?"SUSPENDED":action==="RESUME"?"ACTIVE":"CLOSED";
        if(conversation.status==="CLOSED")return fail(409,"CONVERSATION_CLOSED","Closed conversations are permanent and cannot be reopened.");
        if(action==="SUSPEND"&&conversation.status!=="ACTIVE")return fail(409,"CONVERSATION_STATE_CONFLICT","Only an active conversation can be suspended.");
        if(action==="RESUME"&&conversation.status!=="SUSPENDED")return fail(409,"CONVERSATION_STATE_CONFLICT","Only a suspended conversation can be resumed.");
        const updated=await supabaseWrite(env,"comms_conversations",`id=eq.${conversation.id}&status=eq.${conversation.status}`,"PATCH",{status:nextStatus,updated_at:new Date().toISOString()},"return=representation");
        if(!Array.isArray(updated)||!updated.length)return fail(409,"CONVERSATION_STATE_CONFLICT","Conversation state changed; reload and retry.");
        const auditAction=action==="SUSPEND"?"CHAT_SUSPENDED":action==="RESUME"?"CHAT_RESUMED":"CHAT_CLOSED";
        await supabaseWrite(env,"comms_conversation_audit","","POST",{
          conversation_id:conversation.id,mission_id:conversation.mission_id||null,orm_identity:conversation.orm_identity||null,
          action:auditAction,actor_user_id:principal.sub,actor_staff_id:principal.actor_id,
          reason,metadata:{channel_type:conversation.channel_type,previous_status:conversation.status,next_status:nextStatus}
        },"return=minimal");
        const room=env.CONVERSATION_ROOMS.get(env.CONVERSATION_ROOMS.idFromName(conversation.conversation_key));
        await room.fetch("https://room/moderate",{method:"POST",body:JSON.stringify({status:nextStatus,action:auditAction,reason})});
        return json({success:true,conversation_id:conversation.id,status:nextStatus},200,headers);
      }
      return fail(405,"OVERSIGHT_METHOD_NOT_ALLOWED","Unsupported oversight action.");
    }
    if(url.pathname==="/v1/conversations"&&request.method==="GET"){
      const principal=await authenticate(request,env);if(!principal)return fail(401,"AUTHENTICATION_REQUIRED","Valid application session required.");
      const missionId=url.searchParams.get("mission_id");if(missionId&&!validMissionId(missionId))return fail(400,"MISSION_ID_INVALID","Mission ID is not canonical.");
      const requestedScope=url.searchParams.get("scope_type")||"";
      if(missionId&&request.headers.get("X-15D-Mission-ID")?.toUpperCase()!==missionId)return fail(400,"MISSION_SCOPE_HEADER_REQUIRED","X-15D-Mission-ID must match the mission_id query.");
      if(requestedScope==="MISSION"&&!missionId)return fail(400,"MISSION_SCOPE_HEADER_REQUIRED","Mission-scoped conversation listing requires mission_id and X-15D-Mission-ID.");
      if(requestedScope==="ORM"){
        const ormHeader=request.headers.get("X-15D-ORM-Identity")||"";
        if(!validOrmIdentity(ormHeader))return fail(400,"ORM_SCOPE_HEADER_REQUIRED","ORM-scoped conversation listing requires a canonical X-15D-ORM-Identity.");
        url.searchParams.set("orm_identity",ormHeader);
      }
      if(requestedScope&& !["MISSION","ORM"].includes(requestedScope))return fail(400,"SCOPE_TYPE_INVALID","Unsupported conversation scope.");
      const channels=["ORM_DIRECT","MISSION_ICC_PROTOCOL","MISSION_CLIENT_ICC","MISSION_CLIENT_PROTOCOL"];
      const channel=url.searchParams.get("channel_type");if(channel&&!channels.includes(channel))return fail(400,"CHANNEL_TYPE_INVALID","Conversation channel type is invalid.");
      const conversations=await listConversations(env,principal,url.searchParams);
      return json({success:true,conversations},200,headers);
    }
    if(url.pathname==="/v1/socket-ticket"&&request.method==="POST"){
      const principal=await authenticate(request,env);if(!principal)return fail(401,"AUTHENTICATION_REQUIRED","Valid application session required.");
      const p=await request.json() as any;if(!isUuid(p.conversation_id))return fail(400,"CONVERSATION_ID_INVALID","Conversation ID must be a UUID.");
      const conversation=await getScopedConversation(env,p.conversation_id,request);if(!conversation||conversation.status!=="ACTIVE")return fail(404,"CONVERSATION_NOT_FOUND","Conversation unavailable.");
      if(!conversationScopeMatches(request,conversation))return fail(400,"CONVERSATION_SCOPE_MISMATCH","Provide the matching Mission ID or ORM identity header.");
      const resolved=await resolveMembership(env,conversation,principal);if(!resolved)return fail(403,"CONVERSATION_ACCESS_DENIED","You are not an active participant.");
      const ticket=await issueTicket(resolved.actor,conversation.id,resolved.membership.id,env.COMMS_TICKET_SECRET);
      return json({success:true,ticket,expires_in:30},200,headers);
    }
    const socketMatch=url.pathname.match(/^\/v1\/conversations\/([0-9a-f-]+)\/socket$/i);
    if(socketMatch&&request.method==="GET"&&request.headers.get("Upgrade")==="websocket"){
      const conversation=await getScopedConversation(env,socketMatch[1],request);if(!conversation||conversation.status!=="ACTIVE")return fail(404,"CONVERSATION_NOT_FOUND","Conversation unavailable.");
      if(!conversationScopeMatches(request,conversation))return fail(400,"CONVERSATION_SCOPE_MISMATCH","Provide mission_id or orm_identity matching the conversation in the WebSocket URL.");
      const ticket=await verifyTicket(url.searchParams.get("ticket")||"",env.COMMS_TICKET_SECRET);if(!ticket||ticket.conversation_id!==conversation.id)return fail(401,"SOCKET_TICKET_INVALID","Socket ticket is invalid or expired.");
      const resolved=await resolveMembership(env,conversation,ticket as Principal);if(!resolved||resolved.membership.id!==ticket.membership_id)return fail(403,"CONVERSATION_ACCESS_DENIED","Conversation membership is not active.");
      const stub=env.CONVERSATION_ROOMS.get(env.CONVERSATION_ROOMS.idFromName(conversation.conversation_key));
      const forwarded=new Request("https://room/socket",{method:"GET",headers:{"Upgrade":"websocket","X-15D-Actor-Context":JSON.stringify(ticket),"X-15D-Conversation-ID":conversation.id}});
      return stub.fetch(forwarded);
    }
    const historyMatch=url.pathname.match(/^\/v1\/conversations\/([0-9a-f-]+)\/messages$/i);
    if(historyMatch&&request.method==="GET"){
      const principal=await authenticate(request,env);if(!principal)return fail(401,"AUTHENTICATION_REQUIRED","Valid application session required.");
      const conversation=await getScopedConversation(env,historyMatch[1],request);if(!conversation)return fail(404,"CONVERSATION_NOT_FOUND","Conversation unavailable.");
      if(!conversationScopeMatches(request,conversation))return fail(400,"CONVERSATION_SCOPE_MISMATCH","Provide the matching Mission ID or ORM identity header.");
      const resolved=await resolveMembership(env,conversation,principal);
      if(!resolved)return fail(403,"CONVERSATION_ACCESS_DENIED","You are not an active participant.");
      if(conversation.status!=="ACTIVE"&&resolved.actor.actor_type!=="ICC")return fail(404,"CONVERSATION_NOT_FOUND","Conversation unavailable.");
      const stub=env.CONVERSATION_ROOMS.get(env.CONVERSATION_ROOMS.idFromName(conversation.conversation_key));
      // The public Worker has already checked the Mission ID / ORM header
      // against the Postgres directory. Carry the exact conversation UUID
      // into the Durable Object so its SQLite history query is independently
      // constrained to this one conversation.
      const target=new URL("https://room/history");target.search=url.search;
      target.searchParams.set("conversation_id",conversation.id);
      return stub.fetch(new Request(target.toString(),{headers:{"X-15D-Conversation-ID":conversation.id}}));
    }
    const eventsMatch=url.pathname.match(/^\/v1\/conversations\/([0-9a-f-]+)\/events$/i);
    if(eventsMatch&&request.method==="GET"){
      const principal=await authenticate(request,env);if(!principal)return fail(401,"AUTHENTICATION_REQUIRED","Valid application session required.");
      const conversation=await getScopedConversation(env,eventsMatch[1],request);if(!conversation||conversation.status!=="ACTIVE")return fail(404,"CONVERSATION_NOT_FOUND","Conversation unavailable.");
      if(!conversationScopeMatches(request,conversation))return fail(400,"CONVERSATION_SCOPE_MISMATCH","Provide the matching Mission ID or ORM identity header.");
      if(!await resolveMembership(env,conversation,principal))return fail(403,"CONVERSATION_ACCESS_DENIED","You are not an active participant.");
      const stub=env.CONVERSATION_ROOMS.get(env.CONVERSATION_ROOMS.idFromName(conversation.conversation_key));
      const target=new URL("https://room/events");target.search=url.search;
      return stub.fetch(new Request(target.toString()));
    }
    const createCallMatch=url.pathname.match(/^\/v1\/conversations\/([0-9a-f-]+)\/calls$/i);
    if(createCallMatch&&request.method==="POST"){
      const principal=await authenticate(request,env);if(!principal)return fail(401,"AUTHENTICATION_REQUIRED","Valid application session required.");
      const conversation=await getScopedConversation(env,createCallMatch[1],request);if(!conversation||conversation.status!=="ACTIVE")return fail(404,"CONVERSATION_NOT_FOUND","Conversation unavailable.");
      if(!conversationScopeMatches(request,conversation))return fail(400,"CONVERSATION_SCOPE_MISMATCH","Provide the matching Mission ID or ORM identity header.");
      const resolved=await resolveMembership(env,conversation,principal);const member=resolved?.membership;if(!member||!member.can_voice)return fail(403,"CALL_NOT_PERMITTED","Voice calling is not permitted.");
      const payload=await request.json() as any;
      if(!["audio","video"].includes(payload.mode))return fail(400,"CALL_MODE_INVALID","Call mode must be audio or video.");
      const mode=payload.mode;
      if(!env.CLOUDFLARE_CALLS_APP_ID||!env.CLOUDFLARE_CALLS_APP_SECRET)return fail(503,"CALLS_NOT_CONFIGURED","Cloudflare Realtime SFU has not been configured.");
      if(mode==="video"&&!member.can_video)return fail(403,"VIDEO_NOT_PERMITTED","Video calling is not permitted.");
      const actorIdentity=resolved!.actor;
      const callId=uuid();const stub=env.CALL_ROOMS.get(env.CALL_ROOMS.idFromName(callId));
      await stub.fetch("https://call/init",{method:"POST",body:JSON.stringify({call_id:callId,conversation_id:conversation.id,mode,created_by:actorIdentity.sub})});
      await env.CONVERSATION_ROOMS.get(env.CONVERSATION_ROOMS.idFromName(conversation.conversation_key)).fetch("https://room/event",{method:"POST",body:JSON.stringify({type:"CALL_STARTED",call_id:callId,mode,created_by:actorIdentity.actor_id})});
      return json({success:true,call_id:callId,mode},201,headers);
    }
    const callMatch=url.pathname.match(/^\/v1\/calls\/([0-9a-f-]+)\/(join|publish|unpublish|subscribe|renegotiate|leave|publications)$/i);
    if(callMatch){
      const principal=await authenticate(request,env);if(!principal)return fail(401,"AUTHENTICATION_REQUIRED","Valid application session required.");
      try{return await routeCall(request,env,principal,callMatch);}catch(e){return fail(502,"CALL_OPERATION_FAILED",e instanceof Error?e.message:"Call operation failed.");}
    }
    return fail(404,"ROUTE_NOT_FOUND","Communications route not found.");
  }
};
