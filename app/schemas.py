from pydantic import BaseModel, Field, IPvAnyAddress
from typing import Optional, List, Dict, Any
from datetime import datetime

class IncidentBase(BaseModel):
    incident_type: str = Field(..., description="Type of incident (e.g., malicious_ip, malware, phishing)")
    source_ip: str = Field(..., description="Source IP address of the incident")
    description: str = Field(..., description="Detailed description of the incident")
    severity: str = Field(default="medium", description="Incident severity (low, medium, high, critical)")

class IncidentCreate(IncidentBase):
    pass

class IncidentResponse(IncidentBase):
    id: int
    status: str
    threat_score: int
    threat_verified: bool
    threat_data: Optional[Dict[str, Any]]
    created_at: datetime
    updated_at: Optional[datetime]
    
    class Config:
        from_attributes = True

class RemediationBase(BaseModel):
    action_type: str = Field(..., description="Type of remediation action")
    details: Optional[Dict[str, Any]] = Field(default=None, description="Additional details for the action")

class RemediationCreate(RemediationBase):
    incident_id: int

class RemediationResponse(RemediationBase):
    id: int
    incident_id: int
    status: str
    created_at: datetime
    completed_at: Optional[datetime]
    error_message: Optional[str]
    
    class Config:
        from_attributes = True

class IncidentWithRemediations(IncidentResponse):
    remediations: List[RemediationResponse] = []

class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    client_id: Optional[str] = None

class ClientCredentials(BaseModel):
    client_id: str
    client_secret: str

class ThreatIntelligenceResponse(BaseModel):
    is_malicious: bool
    confidence_score: float
    threat_type: Optional[str]
    additional_info: Optional[Dict[str, Any]]

class FirewallBlockRequest(BaseModel):
    ip_address: str
    reason: str
    duration_hours: int = Field(default=24, description="Block duration in hours")

class FirewallBlockResponse(BaseModel):
    success: bool
    block_id: Optional[str]
    message: str
