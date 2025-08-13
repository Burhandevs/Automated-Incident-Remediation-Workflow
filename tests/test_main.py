import pytest
from fastapi.testclient import TestClient
from unittest.mock import patch, AsyncMock
from datetime import datetime

from app.main import app
from app.models import Incident, Remediation, ClientCredential
from app.schemas import IncidentCreate

client = TestClient(app)

@pytest.fixture
def mock_db_session():
    """Mock database session"""
    with patch('app.main.get_db') as mock:
        yield mock

@pytest.fixture
def mock_auth():
    """Mock authentication"""
    with patch('app.main.get_current_client') as mock:
        mock.return_value = "test-client"
        yield mock

@pytest.fixture
def mock_threat_intelligence():
    """Mock threat intelligence service"""
    with patch('app.threat_intelligence.threat_intelligence_service.check_ip_reputation') as mock:
        mock.return_value = AsyncMock(
            is_malicious=True,
            confidence_score=0.85,
            threat_type="malicious_ip",
            additional_info={"source": "test"}
        )
        yield mock

@pytest.fixture
def mock_remediation():
    """Mock remediation service"""
    with patch('app.remediation.remediation_service.block_ip_address') as mock:
        mock.return_value = AsyncMock(
            success=True,
            block_id="test-block-123",
            message="IP blocked successfully"
        )
        yield mock

class TestHealthCheck:
    def test_health_check(self):
        """Test health check endpoint"""
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "timestamp" in data

class TestAuthentication:
    def test_token_endpoint_missing_credentials(self):
        """Test token endpoint with missing credentials"""
        response = client.post("/token", data={})
        assert response.status_code == 422

    def test_token_endpoint_invalid_credentials(self, mock_db_session):
        """Test token endpoint with invalid credentials"""
        # Mock database to return no client
        mock_db_session.return_value.__enter__.return_value.query.return_value.filter.return_value.first.return_value = None
        
        response = client.post("/token", data={
            "username": "invalid",
            "password": "invalid"
        })
        assert response.status_code == 401

class TestIncidentManagement:
    def test_create_incident_success(self, mock_auth, mock_db_session, mock_threat_intelligence, mock_remediation):
        """Test successful incident creation"""
        # Mock database operations
        mock_db = mock_db_session.return_value.__enter__.return_value
        mock_db.add = AsyncMock()
        mock_db.commit = AsyncMock()
        mock_db.refresh = AsyncMock()
        
        incident_data = {
            "incident_type": "malicious_ip",
            "source_ip": "192.168.1.100",
            "description": "Test malicious IP",
            "severity": "high"
        }
        
        response = client.post("/incident", json=incident_data)
        assert response.status_code == 200
        
        # Verify incident was created
        mock_db.add.assert_called()
        mock_db.commit.assert_called()

    def test_create_incident_malicious_ip_triggers_remediation(self, mock_auth, mock_db_session, mock_threat_intelligence, mock_remediation):
        """Test that malicious IP incidents trigger remediation"""
        # Mock database operations
        mock_db = mock_db_session.return_value.__enter__.return_value
        mock_db.add = AsyncMock()
        mock_db.commit = AsyncMock()
        mock_db.refresh = AsyncMock()
        
        incident_data = {
            "incident_type": "malicious_ip",
            "source_ip": "192.168.1.100",
            "description": "Test malicious IP",
            "severity": "high"
        }
        
        response = client.post("/incident", json=incident_data)
        assert response.status_code == 200
        
        # Verify remediation was triggered
        mock_remediation.assert_called_once()

    def test_create_incident_validation_error(self, mock_auth):
        """Test incident creation with validation errors"""
        # Missing required fields
        incident_data = {
            "incident_type": "malicious_ip"
            # Missing source_ip and description
        }
        
        response = client.post("/incident", json=incident_data)
        assert response.status_code == 422

    def test_get_incident_not_found(self, mock_auth, mock_db_session):
        """Test getting non-existent incident"""
        # Mock database to return no incident
        mock_db = mock_db_session.return_value.__enter__.return_value
        mock_db.query.return_value.filter.return_value.first.return_value = None
        
        response = client.get("/incident/999")
        assert response.status_code == 404

    def test_list_incidents(self, mock_auth, mock_db_session):
        """Test listing incidents"""
        # Mock database to return empty list
        mock_db = mock_db_session.return_value.__enter__.return_value
        mock_db.query.return_value.offset.return_value.limit.return_value.all.return_value = []
        
        response = client.get("/incidents")
        assert response.status_code == 200
        assert response.json() == []

class TestRemediation:
    def test_list_remediations(self, mock_auth, mock_db_session):
        """Test listing remediations"""
        # Mock database to return empty list
        mock_db = mock_db_session.return_value.__enter__.return_value
        mock_db.query.return_value.offset.return_value.limit.return_value.all.return_value = []
        
        response = client.get("/remediations")
        assert response.status_code == 200
        assert response.json() == []

    def test_create_remediation_incident_not_found(self, mock_auth, mock_db_session):
        """Test creating remediation for non-existent incident"""
        # Mock database to return no incident
        mock_db = mock_db_session.return_value.__enter__.return_value
        mock_db.query.return_value.filter.return_value.first.return_value = None
        
        remediation_data = {
            "incident_id": 999,
            "action_type": "ip_block"
        }
        
        response = client.post("/remediation", json=remediation_data)
        assert response.status_code == 404

    def test_trigger_remediation_success(self, mock_auth, mock_db_session, mock_remediation):
        """Test successful manual remediation trigger"""
        # Mock incident exists
        mock_incident = Incident(
            id=1,
            source_ip="192.168.1.100",
            incident_type="malicious_ip",
            description="Test incident"
        )
        
        mock_db = mock_db_session.return_value.__enter__.return_value
        mock_db.query.return_value.filter.return_value.first.return_value = mock_incident
        mock_db.add = AsyncMock()
        mock_db.commit = AsyncMock()
        
        response = client.post("/remediation/1/trigger", params={"action_type": "ip_block"})
        assert response.status_code == 200
        
        data = response.json()
        assert data["success"] is True
        assert "remediation_id" in data

    def test_trigger_remediation_incident_not_found(self, mock_auth, mock_db_session):
        """Test remediation trigger for non-existent incident"""
        # Mock database to return no incident
        mock_db = mock_db_session.return_value.__enter__.return_value
        mock_db.query.return_value.filter.return_value.first.return_value = None
        
        response = client.post("/remediation/999/trigger")
        assert response.status_code == 404

class TestErrorHandling:
    def test_invalid_json(self):
        """Test handling of invalid JSON"""
        response = client.post("/incident", data="invalid json")
        assert response.status_code == 422

    def test_method_not_allowed(self):
        """Test method not allowed"""
        response = client.put("/incident")
        assert response.status_code == 405

    def test_not_found(self):
        """Test 404 handling"""
        response = client.get("/nonexistent")
        assert response.status_code == 404

@pytest.mark.asyncio
async def test_threat_intelligence_integration():
    """Test threat intelligence service integration"""
    from app.threat_intelligence import threat_intelligence_service
    
    # Mock the HTTP client
    with patch('httpx.AsyncClient') as mock_client:
        mock_response = AsyncMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "data": {
                "abuseConfidenceScore": 75,
                "countryCode": "US",
                "usageType": "Data Center"
            }
        }
        
        mock_client.return_value.__aenter__.return_value.get.return_value = mock_response
        
        result = await threat_intelligence_service.check_ip_reputation("192.168.1.100")
        
        assert result.is_malicious is True
        assert result.confidence_score > 0.5
        assert result.threat_type == "malicious_ip"

@pytest.mark.asyncio
async def test_remediation_service():
    """Test remediation service"""
    from app.remediation import remediation_service
    
    # Test simulation mode
    result = await remediation_service.simulate_firewall_api("192.168.1.100", "block")
    
    assert result.success is True
    assert "block_id" in result.message
