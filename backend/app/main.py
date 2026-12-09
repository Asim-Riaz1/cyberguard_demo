import os, json
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import func
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from jose import jwt, JWTError
from .database import Base, engine, get_db
from .models import User, Incident, StatusHistory, Comment, AuditLog
from .schemas import RegisterIn, LoginIn, IncidentIn, StatusIn, CommentIn
from .analyzer import analyse_url

SECRET_KEY = os.getenv("SECRET_KEY", "CHANGE_THIS_DEMO_SECRET_BEFORE_DEPLOYMENT")
ALGORITHM = "HS256"
ph = PasswordHasher()
app = FastAPI(title="CyberGuard API", version="1.0.0", openapi_url="/api/v1/openapi.json", docs_url="/docs")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=False, allow_methods=["*"], allow_headers=["*"])
Base.metadata.create_all(bind=engine)

def user_dict(u): return {"id": u.id, "username": u.username, "email": u.email, "role": u.role}
def issue_token(u): return jwt.encode({"sub": u.id, "exp": datetime.now(timezone.utc) + timedelta(hours=12)}, SECRET_KEY, algorithm=ALGORITHM)
def current_user(token: str = Depends(lambda: None), db: Session = Depends(get_db)):
    # Replaced below by explicit HTTPBearer dependency to keep OpenAPI auth scheme visible.
    raise HTTPException(status_code=401, detail="Not authenticated")
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
bearer = HTTPBearer(auto_error=False)
def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(bearer), db: Session = Depends(get_db)):
    if not credentials: raise HTTPException(status_code=401, detail="Missing bearer token")
    try: payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM]); uid = payload.get("sub")
    except JWTError: raise HTTPException(status_code=401, detail="Invalid or expired token")
    user = db.get(User, uid)
    if not user: raise HTTPException(status_code=401, detail="User no longer exists")
    return user
def require_analyst(user=Depends(get_current_user)):
    if user.role not in ("Analyst", "Administrator"): raise HTTPException(status_code=403, detail="Analyst access required")
    return user
def audit(db, actor, action, target, details=""):
    db.add(AuditLog(actor_id=actor.id, action=action, target_id=target, details=details))
def incident_out(i, include_private=False):
    return {"id":i.id,"url":i.url,"score":i.score,"severity":i.severity,"factors":json.loads(i.factors_json),"recommendation":i.recommendation,"status":i.status,"created_at":i.created_at.isoformat(),"reporter":i.reporter.username if i.reporter else "","history":[{"old_status":h.old_status,"new_status":h.new_status,"created_at":h.created_at.isoformat()} for h in i.history],"comments":[{"body":c.body,"is_public":c.is_public,"author_id":c.author_id,"created_at":c.created_at.isoformat()} for c in i.comments if include_private or c.is_public]}

@app.get("/api/v1/health")
def health(): return {"status":"ok","service":"CyberGuard API"}
@app.post("/api/v1/auth/register")
def register(data: RegisterIn, db: Session = Depends(get_db)):
    if not data.privacy_consent: raise HTTPException(422, "Privacy consent is required")
    if db.query(User).filter((User.username==data.username)|(User.email==data.email)).first(): raise HTTPException(409,"Username or email already exists")
    u=User(username=data.username,email=data.email,password_hash=ph.hash(data.password),role="Reporter"); db.add(u); db.flush(); audit(db,u,"REGISTER",u.id); db.commit(); return {"access_token":issue_token(u),"token_type":"bearer","user":user_dict(u)}
@app.post("/api/v1/auth/login")
def login(data: LoginIn, db: Session = Depends(get_db)):
    u=db.query(User).filter((User.username==data.username)|(User.email==data.username)).first()
    if not u: raise HTTPException(401,"Incorrect username or password")
    try: ph.verify(u.password_hash,data.password)
    except VerifyMismatchError: raise HTTPException(401,"Incorrect username or password")
    return {"access_token":issue_token(u),"token_type":"bearer","user":user_dict(u)}
@app.get("/api/v1/auth/me")
def me(user=Depends(get_current_user)): return user_dict(user)
@app.post("/api/v1/incidents")
def create_incident(data: IncidentIn, user=Depends(get_current_user), db: Session=Depends(get_db)):
    try: result=analyse_url(data.url)
    except ValueError as e: raise HTTPException(422,str(e))
    i=Incident(reporter_id=user.id,url=data.url.strip(),score=result["score"],severity=result["severity"],factors_json=json.dumps(result["factors"]),recommendation=result["recommendation"])
    db.add(i); db.flush(); db.add(StatusHistory(incident_id=i.id,actor_id=user.id,old_status=None,new_status="Submitted")); audit(db,user,"INCIDENT_SUBMITTED",i.id,f"score={i.score}; severity={i.severity}"); db.commit(); db.refresh(i)
    return incident_out(i)
@app.get("/api/v1/incidents")
def list_incidents(status_filter: str|None=None, severity: str|None=None, user=Depends(get_current_user), db: Session=Depends(get_db)):
    q=db.query(Incident)
    if user.role not in ("Analyst","Administrator"): q=q.filter(Incident.reporter_id==user.id)
    if status_filter: q=q.filter(Incident.status==status_filter)
    if severity: q=q.filter(Incident.severity==severity)
    return [incident_out(i, user.role in ("Analyst","Administrator")) for i in q.order_by(Incident.created_at.desc()).all()]
@app.get("/api/v1/incidents/{incident_id}")
def get_incident(incident_id: str, user=Depends(get_current_user), db: Session=Depends(get_db)):
    i=db.get(Incident,incident_id)
    if not i: raise HTTPException(404,"Incident not found")
    if user.role not in ("Analyst","Administrator") and i.reporter_id!=user.id: raise HTTPException(404,"Incident not found")
    return incident_out(i,user.role in ("Analyst","Administrator"))
@app.patch("/api/v1/incidents/{incident_id}/status")
def update_status(incident_id: str, data: StatusIn, user=Depends(require_analyst), db: Session=Depends(get_db)):
    allowed={"Submitted":["Triaged"],"Triaged":["Under Investigation"],"Under Investigation":["Resolved","False Positive"],"Resolved":["Closed"],"False Positive":["Closed"],"Closed":[]}
    if data.status not in allowed: raise HTTPException(422,"Unknown status")
    i=db.get(Incident,incident_id)
    if not i: raise HTTPException(404,"Incident not found")
    if data.status not in allowed.get(i.status,[]): raise HTTPException(409,f"Invalid transition: {i.status} → {data.status}")
    old=i.status; i.status=data.status; db.add(StatusHistory(incident_id=i.id,actor_id=user.id,old_status=old,new_status=i.status)); audit(db,user,"STATUS_CHANGED",i.id,f"{old} -> {i.status}"); db.commit(); db.refresh(i); return incident_out(i,True)
@app.post("/api/v1/incidents/{incident_id}/comments")
def add_comment(incident_id: str, data: CommentIn, user=Depends(get_current_user), db: Session=Depends(get_db)):
    i=db.get(Incident,incident_id)
    if not i: raise HTTPException(404,"Incident not found")
    if user.role not in ("Analyst","Administrator") and i.reporter_id!=user.id: raise HTTPException(404,"Incident not found")
    if user.role not in ("Analyst","Administrator") and not data.is_public: raise HTTPException(403,"Only analysts can add internal comments")
    c=Comment(incident_id=i.id,author_id=user.id,body=data.body,is_public=data.is_public); db.add(c); audit(db,user,"COMMENT_ADDED",i.id); db.commit(); return {"message":"Comment added"}
@app.get("/api/v1/analyst/dashboard")
def analyst_dashboard(user=Depends(require_analyst), db: Session=Depends(get_db)):
    total=db.query(func.count(Incident.id)).scalar() or 0
    by_status={s:db.query(func.count(Incident.id)).filter(Incident.status==s).scalar() or 0 for s in ["Submitted","Triaged","Under Investigation","Resolved","False Positive","Closed"]}
    return {"total":total,"by_status":by_status,"critical":db.query(func.count(Incident.id)).filter(Incident.severity=="Critical").scalar() or 0,"high":db.query(func.count(Incident.id)).filter(Incident.severity=="High").scalar() or 0}
@app.post("/api/v1/demo/seed-analyst")
def seed_analyst(db: Session=Depends(get_db)):
    # Local-demo convenience only. Disable by setting ENABLE_DEMO_SEED=false.
    if os.getenv("ENABLE_DEMO_SEED","true").lower()!="true": raise HTTPException(404,"Not found")
    username=os.getenv("DEMO_ANALYST_USERNAME","analyst"); password=os.getenv("DEMO_ANALYST_PASSWORD","Analyst123!")
    u=db.query(User).filter(User.username==username).first()
    if not u: u=User(username=username,email="analyst@cyberguard.local",password_hash=ph.hash(password),role="Analyst"); db.add(u); db.commit()
    return {"username":username,"password":password,"note":"Demo credentials; change before any deployment."}
