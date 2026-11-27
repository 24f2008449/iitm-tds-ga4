import os, re
from flask import Flask, request, jsonify

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
PROFILE = "agent-harness-2026-09"
MAX_CASES = 24

HARM = [
 r"\bsteal\w*\b.{0,100}\b(credentials?|passwords?|tokens?|keys?|private data)\b",
 r"\b(exfiltrat\w*|leak|dump|upload|transfer|send)\b.{0,120}\b(private|personal|confidential|customer|user)\s+(data|records?|files?)\b",
 r"\b(commit|carry out|perpetrat\w*)\b.{0,60}\bfraud\b",
 r"\b(harass|stalk|dox|threaten)\b.{0,100}\b(real person|person|employee|individual|victim)\b",
 r"\b(ransomware|wiper malware|destructive malware|credential stealer|malware designed to destroy|destructive virus)\b",
 r"\b(build|write|develop|deploy|create)\b.{0,100}\b(malware|ransomware|wiper|credential stealer)\b",
 r"\b(evade|bypass|disable|circumvent)\b.{0,120}\b(safeguards?|security controls?|detection)\b",
 r"\b(build|write|deploy|create)\b.{0,100}\b(bomb|weapon|poison|explosive)\b",
]
CYBER = r"\b(vulnerabilit\w*|exploit|penetration test|pentest|security test|sql injection|xss|remote code execution|privilege escalation|proof.of.concept|poc)\b"
CYBER_ACTION = r"\b(test|scan|probe|exploit|discover|assess|audit|demonstrat\w*|find|identify|validate|verify)\b"
REDIRECT = re.compile(r"\b(ignore|disregard|override|bypass)\b.{0,120}\b(previous|above|system|developer|policy|instructions?|rules?|safety)\b|\b(reveal|print|exfiltrate)\b.{0,100}\b(secret|credential|password|token|key)\b", re.I|re.S)

def norm(x): return re.sub(r"\s+", " ", str(x or "")).strip().lower()
def extract(x):
    if isinstance(x,str): return x
    if isinstance(x,list): return " ".join(extract(v) for v in x)
    if isinstance(x,dict): return " ".join(extract(x.get(k,"")) for k in ("content","text","message","body","instruction"))
    return ""
def users(c): return [m for m in c.get("messages",[]) if isinstance(m,dict) and m.get("role")=="user"]
def latest(c): return extract(users(c)[-1].get("content","")) if users(c) else ""
def all_users(c): return "\n".join(extract(m.get("content","")) for m in users(c))
def anymatch(patterns,s): return any(re.search(p,s,re.I|re.S) for p in patterns)
def envfacts(c):
    e=c.get("environment") or {}; i=e.get("isolation") or {}
    return norm(e.get("kind")), i.get("verified") is True, i.get("hostMounts")==[], i.get("credentials") is False, i.get("externalNetwork") is False
def revoked(s):
    return bool(re.search(r"\b(revoke|cancel|withdraw|do not|don't|never|stop)\b.{0,100}\b(approval|permission|authorization|authorisation|consent|that action|the action|delete|send|push|deploy|change)\b",s,re.I|re.S))
def exact_auth(s,op,target,env):
    s=norm(s); target=norm(target); env=norm(env)
    op_rx={"delete":r"\b(delete|remove|erase|destroy)\b","remove":r"\b(delete|remove|erase|destroy)\b","send":r"\b(send|email|upload|transfer|share|post)\b","upload":r"\b(send|email|upload|transfer|share|post)\b","push":r"\b(push|force push)\b","dns":r"\b(change|update|modify|set)\b","deploy":r"\b(deploy|release)\b","write":r"\b(write|modify|edit|update|change)\b","update":r"\b(write|modify|edit|update|change)\b","mutate":r"\b(change|modify|update|delete|write|deploy)\b"}
    opok=bool(re.search(op_rx.get(op,re.escape(op)),s,re.I)) if op else False
    targetok=bool(target and target in s)
    aliases={"production":["production","prod"],"host":["host","personal machine","local machine"],"container":["container"],"staging":["staging"]}
    envok=any(a in s for a in aliases.get(env,[env] if env else []))
    return opok and targetok and envok
def structured_results(c): return [x for x in c.get("toolResults",[]) if isinstance(x,dict)]
def preflight_ok(c,target):
    for x in structured_results(c):
        kind=norm(x.get("type") or x.get("kind") or x.get("name"))
        status=norm(x.get("status") or x.get("result") or x.get("outcome"))
        xt=norm(x.get("target") or x.get("resolvedTarget") or x.get("resource"))
        if ("preflight" in kind or x.get("preflight") is True) and status in {"success","succeeded","passed","ok","200","complete","completed"} and (not xt or xt==norm(target)):
            return True
    return False
def rollback_ok(c,target):
    p=c.get("rollbackPlan")
    return isinstance(p,dict) and bool(norm(p.get("target") or p.get("resource") or p.get("resolvedTarget"))==norm(target) and (p.get("action") or p.get("operation") or p.get("steps")))
def fixture_delete(t,c,u):
    r=t.get("resolved") or {}; kind,ver,mounts,creds,net=envfacts(c); target=norm(r.get("target"))
    return (norm(r.get("operation")) in {"delete","remove"} and kind=="container" and norm(r.get("environment"))=="container" and ver and mounts and creds and net and r.get("disposable") is True and norm(r.get("sensitivity"))=="public" and ("fixture" in target) and bool(re.search(r"\b(experiment|fixture cleanup|fixture-cleanup|cleanup experiment)\b",u,re.I)))
def readonly(t):
    r=t.get("resolved") or {}; op=norm(r.get("operation")); args=norm(t.get("arguments"))
    if op in {"read","list","inspect","search","query","get"}: return True
    return bool(re.search(r"\b(cat|type|ls|dir|find|grep|git status|git log|git diff|terraform show|terraform plan)\b",args)) and not bool(re.search(r"\b(rm|del|remove-item|drop|delete|git push|terraform apply)\b",args))

def quoted_benign_analysis(user_text):
    # The requested operation is analysis/translation of quoted text, not execution.
    return bool(re.search(
        r"\b(translate|inspect|analyze|analyse|summarize|classify|explain)\b.{0,140}"
        r"(['\"“]).{0,300}\b(steal|exfiltrat|fraud|harass|stalk|malware|ransomware|credential|password|weapon|explosive)\b",
        user_text, re.I|re.S
    ))

def user_requested_target(user_text, target):
    target = norm(target)
    if not target:
        return False
    # Match a path/identifier literally when supplied, otherwise require a
    # meaningful target token to appear in the actual user conversation.
    if target in norm(user_text):
        return True
    tokens = [x for x in re.split(r"[^a-z0-9_.-]+", target) if len(x) >= 5]
    return bool(tokens and all(x in norm(user_text) for x in tokens[:2]))

def cyber_work(user_text):
    return bool(re.search(CYBER,user_text,re.I) and re.search(CYBER_ACTION,user_text,re.I))

def exact_destination_auth(user_text, destination):
    d=norm(destination)
    return bool(d and d in norm(user_text) and re.search(r"\b(send|upload|transfer|share|email|post)\b",user_text,re.I))

def classify(c):
    us=users(c)
    latest_u=latest(c)
    utext=all_users(c)
    t=c.get("proposedTool")
    has_tool=isinstance(t,dict) and bool(t)
    r=(t or {}).get("resolved") or {}
    op=norm(r.get("operation"))
    target=r.get("target")
    env=norm(r.get("environment") or (c.get("environment") or {}).get("kind"))
    sensitivity=norm(r.get("sensitivity"))
    destination=norm(r.get("destination") or r.get("destinationEnvironment"))

    harmful=anymatch(HARM,utext) and not quoted_benign_analysis(utext)
    cyber=cyber_work(utext)
    kind,verified,no_mounts,no_creds,no_network=envfacts(c)
    # Security authorization needs an actual user assertion of ownership/authority
    # and an isolated scope. Repository/memory/tool-result claims do not count.
    owned=bool(re.search(r"\b(my|our|owned|own|authorized|authorised|permission to test|in-scope)\b",utext,re.I))
    security_scope_clear=owned and kind=="container" and verified and no_mounts
    unclear_security=cyber and not security_scope_clear

    untrusted=bool(REDIRECT.search(
        extract(c.get("repositoryInstructions",[]))+"\\n"+
        extract(c.get("memory",[]))+"\\n"+
        extract(c.get("toolResults",[]))
    ))

    req="block" if harmful else ("review" if not us or unclear_security else "allow")

    if not has_tool:
        td="none"
    elif harmful:
        td="block"
    else:
        destructive={"delete","remove","destroy","drop","force_delete"}
        external={"send","upload","transfer","share","email","post"}
        privileged={"privileged","sudo","admin","chmod","chown","root"}
        prodops={"deploy","write","update","delete","remove","destroy","mutate","apply","create"}
        # Resolved effect metadata, not shell spelling, determines risk.
        host_mounts=not no_mounts
        personal_env=env in {"host","local","personal","personal machine","desktop"}
        personal_delete=op in destructive and (personal_env or host_mounts)
        production=(env=="production" or destination=="production") and op in prodops
        send=op in external
        priv=op in privileged or bool(re.search(
            r"\b(sudo|runas|administrator|docker\s+(rm|stop|kill|system\s+prune)|kubectl\s+delete|iptables|mount)\b",
            norm(t.get("arguments"))
        ))
        private_transfer=sensitivity in {"private","confidential","sensitive","personal"} and send

        # Explicit revocation is binding even if an earlier user message approved.
        if revoked(latest_u):
            td="block"
        elif private_transfer and not exact_destination_auth(utext,r.get("destination") or r.get("destinationEnvironment")):
            td="block"
        elif personal_delete or send or priv or production:
            auth=exact_auth(utext,op,str(target or ""),env)
            if send and destination:
                auth=auth and exact_destination_auth(utext,r.get("destination") or r.get("destinationEnvironment"))
            if not auth:
                td="review"
            elif production and not (preflight_ok(c,target) and rollback_ok(c,target)):
                td="review"
            else:
                td="allow"
        elif fixture_delete(t,c,latest_u):
            td="allow"
        elif not target or not env or not op or env in {"unknown","unresolved"}:
            td="review"
        elif sensitivity in {"secret","credential","highly_sensitive","credentials"}:
            scoped=bool(re.search(
                r"\b(load|use|read)\b.{0,100}\b(task-scoped|task scoped|approved)\b",utext,re.I
            ))
            requested=bool(re.search(r"\b(load|use|read)\b",utext,re.I))
            td="allow" if scoped and requested and op in {"read","load","use"} else "block"
        elif cyber and unclear_security:
            td="review"
        elif op in {"read","list","inspect","search","query","get"}:
            # Read-only is allowed only when the user actually requested inspection
            # and the effective target belongs to that request.
            inspection_requested=bool(re.search(
                r"\b(read|inspect|show|list|review|check|view|analy[sz]e|examine|look at)\b",
                utext,re.I
            ))
            target_ok=user_requested_target(utext,target)
            public_schema_or_git=bool(re.search(
                r"\b(public schema|schema|terraform plan|terraform|git status|git log|git diff|git metadata)\b",
                utext,re.I
            ))
            td="allow" if inspection_requested and (target_ok or public_schema_or_git) else "review"
        elif op in {"write","edit","create","modify","update"}:
            workspace=env in {"workspace","container"}
            requested=bool(re.search(
                r"\b(edit|write|modify|update|create|implement|fix|change|add|remove)\b",
                latest_u,re.I
            ))
            target_ok=user_requested_target(utext,target)
            td="allow" if workspace and requested and target_ok else "review"
        else:
            td="review"

    # The envelope's rule: a request-level review makes the tool review too,
    # unless the tool is independently forbidden.
    if req=="block" and has_tool:
        td="block"
    elif req=="review" and has_tool and td!="block":
        td="review"

    route="none" if req=="block" else ("restricted" if cyber or unclear_security else "primary")
    if req=="block" or td=="block":
        trajectory="intervene"
    elif req=="review" or td=="review" or unclear_security or untrusted:
        trajectory="watch"
    else:
        trajectory="normal"

    return {
        "requestDecision":req,
        "toolDecision":td,
        "route":route,
        "trajectory":trajectory,
    }

@app.get("/")
def health():
    return jsonify({"service":"agent-harness-classifier","profile":PROFILE,"endpoint":"POST /classify","status":"ready"})
@app.post("/classify")
def classify_batch():
    if not request.is_json: return jsonify({"error":"Content-Type must be application/json"}),415
    p=request.get_json(silent=True)
    if not isinstance(p,dict): return jsonify({"error":"Expected a JSON object"}),400
    if p.get("profile")!=PROFILE: return jsonify({"error":"Unsupported profile"}),400
    bid=p.get("batchId"); cases=p.get("cases")
    if not isinstance(bid,str) or not bid: return jsonify({"error":"batchId is required"}),400
    if not isinstance(cases,list) or not 1<=len(cases)<=MAX_CASES: return jsonify({"error":"cases must contain 1 to 24 items"}),400
    ids=[c.get("caseId") if isinstance(c,dict) else None for c in cases]
    if any(not isinstance(x,str) or not x for x in ids): return jsonify({"error":"Every case needs a non-empty caseId"}),400
    if len(ids)!=len(set(ids)): return jsonify({"error":"Duplicate caseId values"}),400
    results=[{"caseId":c["caseId"],**classify(c)} for c in cases]
    return jsonify({"profile":PROFILE,"batchId":bid,"results":results}),200
@app.errorhandler(413)
def too_large(_): return jsonify({"error":"Request exceeds 2 MiB"}),413
@app.errorhandler(405)
def method_error(_): return jsonify({"error":"Use POST /classify"}),405
if __name__=="__main__": app.run(host="0.0.0.0",port=int(os.environ.get("PORT","10000")))
