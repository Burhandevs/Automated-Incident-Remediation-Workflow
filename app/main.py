from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
import logging
import time
from datetime import datetime, timedelta
import os
from dotenv import load_dotenv

from .database import get_db, create_tables
from .models import Incident, Remediation, ClientCredential
from .schemas import (
    IncidentCreate, IncidentResponse, RemediationCreate, RemediationResponse,
    Token, ClientCredentials, IncidentWithRemediations
)
from .auth import (
    verify_client_credentials, create_access_token, get_current_client,
    ACCESS_TOKEN_EXPIRE_MINUTES
)
from .threat_intelligence import threat_intelligence_service
from .remediation import remediation_service

load_dotenv()

# Configure logging
logging.basicConfig(
    level=getattr(logging, os.getenv("LOG_LEVEL", "INFO")),
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

# Create FastAPI app
app = FastAPI(
    title="Incident Resolver API",
    description="Automated security incident remediation service",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Request logging middleware
@app.middleware("http")
async def log_requests(request: Request, call_next):
    start_time = time.time()
    
    # Get client IP
    client_ip = request.client.host if request.client else "unknown"
    
    # Log request
    logger.info(f"Request: {request.method} {request.url.path} from {client_ip}")
    
    response = await call_next(request)
    
    # Log response
    process_time = time.time() - start_time
    logger.info(f"Response: {response.status_code} in {process_time:.3f}s")
    
    return response

# Startup event
@app.on_event("startup")
async def startup_event():
    logger.info("Starting Incident Resolver service...")
    create_tables()
    logger.info("Database tables created/verified")

# Health check endpoint
@app.get("/health")
async def health_check():
    return {"status": "healthy", "timestamp": datetime.utcnow()}

# Authentication endpoint
@app.post("/token", response_model=Token)
async def login_for_access_token(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db)
):
    """OAuth2 client credentials flow for obtaining access token"""
    if not verify_client_credentials(form_data.username, form_data.password, db):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect client credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": form_data.username}, expires_delta=access_token_expires
    )
    
    # Update last used timestamp
    client = db.query(ClientCredential).filter(
        ClientCredential.client_id == form_data.username
    ).first()
    if client:
        client.last_used = datetime.utcnow()
        db.commit()
    
    return {"access_token": access_token, "token_type": "bearer"}

# Incident management endpoints
@app.post("/incident", response_model=IncidentResponse)
async def create_incident(
    incident: IncidentCreate,
    current_client: str = Depends(get_current_client),
    db: Session = Depends(get_db)
):
    """Create a new security incident"""
    logger.info(f"Creating incident for IP {incident.source_ip} from client {current_client}")
    
    # Create incident record
    db_incident = Incident(
        incident_type=incident.incident_type,
        source_ip=incident.source_ip,
        description=incident.description,
        severity=incident.severity
    )
    
    db.add(db_incident)
    db.commit()
    db.refresh(db_incident)
    
    # If incident type is malicious_ip, perform threat intelligence check
    if incident.incident_type == "malicious_ip":
        try:
            threat_info = await threat_intelligence_service.check_ip_reputation(incident.source_ip)
            
            # Update incident with threat intelligence data
            db_incident.threat_score = int(threat_info.confidence_score * 100)
            db_incident.threat_verified = threat_info.is_malicious
            db_incident.threat_data = threat_info.additional_info
            
            # If verified malicious, trigger remediation
            if threat_info.is_malicious:
                logger.info(f"IP {incident.source_ip} verified as malicious, triggering remediation")
                
                # Create remediation record
                remediation = Remediation(
                    incident_id=db_incident.id,
                    action_type="ip_block",
                    details={
                        "threat_score": db_incident.threat_score,
                        "threat_type": threat_info.threat_type,
                        "reason": f"Automated block due to malicious IP detection (score: {db_incident.threat_score})"
                    }
                )
                
                db.add(remediation)
                db.commit()
                
                # Perform actual remediation
                try:
                    block_result = await remediation_service.block_ip_address(
                        incident.source_ip,
                        f"Automated block due to malicious IP detection (score: {db_incident.threat_score})"
                    )
                    
                    if block_result.success:
                        remediation.status = "success"
                        remediation.completed_at = datetime.utcnow()
                        remediation.details["block_id"] = block_result.block_id
                        remediation.details["firewall_response"] = block_result.message
                    else:
                        remediation.status = "failed"
                        remediation.error_message = block_result.message
                        remediation.details["firewall_error"] = block_result.message
                    
                    db.commit()
                    logger.info(f"Remediation completed for incident {db_incident.id}: {remediation.status}")
                
                except Exception as e:
                    logger.error(f"Error during remediation: {e}")
                    remediation.status = "failed"
                    remediation.error_message = str(e)
                    db.commit()
            
            db.commit()
            
        except Exception as e:
            logger.error(f"Error during threat intelligence check: {e}")
            db_incident.threat_data = {"error": str(e)}
            db.commit()
    
    return db_incident

@app.get("/incident/{incident_id}", response_model=IncidentWithRemediations)
async def get_incident(
    incident_id: int,
    current_client: str = Depends(get_current_client),
    db: Session = Depends(get_db)
):
    """Get incident details with remediation history"""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    return incident

@app.get("/incidents", response_model=list[IncidentResponse])
async def list_incidents(
    skip: int = 0,
    limit: int = 100,
    current_client: str = Depends(get_current_client),
    db: Session = Depends(get_db)
):
    """List all incidents with pagination"""
    incidents = db.query(Incident).offset(skip).limit(limit).all()
    return incidents

# Remediation endpoints
@app.get("/remediations", response_model=list[RemediationResponse])
async def list_remediations(
    skip: int = 0,
    limit: int = 100,
    current_client: str = Depends(get_current_client),
    db: Session = Depends(get_db)
):
    """List all remediation actions with pagination"""
    remediations = db.query(Remediation).offset(skip).limit(limit).all()
    return remediations

@app.post("/remediation", response_model=RemediationResponse)
async def create_remediation(
    remediation: RemediationCreate,
    current_client: str = Depends(get_current_client),
    db: Session = Depends(get_db)
):
    """Create a new remediation action"""
    # Verify incident exists
    incident = db.query(Incident).filter(Incident.id == remediation.incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    db_remediation = Remediation(
        incident_id=remediation.incident_id,
        action_type=remediation.action_type,
        details=remediation.details
    )
    
    db.add(db_remediation)
    db.commit()
    db.refresh(db_remediation)
    
    return db_remediation

# Manual remediation trigger
@app.post("/remediation/{incident_id}/trigger")
async def trigger_remediation(
    incident_id: int,
    action_type: str = "ip_block",
    current_client: str = Depends(get_current_client),
    db: Session = Depends(get_db)
):
    """Manually trigger remediation for an incident"""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    if action_type == "ip_block" and incident.source_ip:
        try:
            # Create remediation record
            remediation = Remediation(
                incident_id=incident_id,
                action_type=action_type,
                details={"manual_trigger": True, "triggered_by": current_client}
            )
            
            db.add(remediation)
            db.commit()
            
            # Perform remediation
            block_result = await remediation_service.block_ip_address(
                incident.source_ip,
                f"Manual remediation trigger by {current_client}"
            )
            
            if block_result.success:
                remediation.status = "success"
                remediation.completed_at = datetime.utcnow()
                remediation.details["block_id"] = block_result.block_id
                remediation.details["firewall_response"] = block_result.message
            else:
                remediation.status = "failed"
                remediation.error_message = block_result.message
            
            db.commit()
            
            return {
                "success": True,
                "remediation_id": remediation.id,
                "status": remediation.status,
                "message": block_result.message
            }
        
        except Exception as e:
            logger.error(f"Error during manual remediation: {e}")
            return {"success": False, "error": str(e)}
    
    return {"success": False, "error": "Unsupported action type or missing source IP"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host=os.getenv("HOST", "0.0.0.0"),
        port=int(os.getenv("PORT", "8000")),
        reload=os.getenv("DEBUG", "false").lower() == "true"
    )
