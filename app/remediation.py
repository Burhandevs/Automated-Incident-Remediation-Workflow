import httpx
import os
from typing import Dict, Any, Optional
from datetime import datetime
from dotenv import load_dotenv
from .schemas import FirewallBlockRequest, FirewallBlockResponse

load_dotenv()

class RemediationService:
    def __init__(self):
        self.firewall_api_url = os.getenv("FIREWALL_API_URL", "http://localhost:8080")
        self.firewall_api_key = os.getenv("FIREWALL_API_KEY", "your-firewall-api-key")
    
    async def block_ip_address(self, ip_address: str, reason: str, duration_hours: int = 24) -> FirewallBlockResponse:
        """Block an IP address using the firewall API"""
        try:
            block_request = FirewallBlockRequest(
                ip_address=ip_address,
                reason=reason,
                duration_hours=duration_hours
            )
            
            async with httpx.AsyncClient() as client:
                headers = {
                    "Authorization": f"Bearer {self.firewall_api_key}",
                    "Content-Type": "application/json"
                }
                
                response = await client.post(
                    f"{self.firewall_api_url}/block",
                    json=block_request.dict(),
                    headers=headers,
                    timeout=30.0
                )
                
                if response.status_code == 200:
                    data = response.json()
                    return FirewallBlockResponse(
                        success=True,
                        block_id=data.get("block_id"),
                        message=f"Successfully blocked IP {ip_address} for {duration_hours} hours"
                    )
                else:
                    return FirewallBlockResponse(
                        success=False,
                        message=f"Firewall API error: {response.status_code} - {response.text}"
                    )
        
        except httpx.TimeoutException:
            return FirewallBlockResponse(
                success=False,
                message=f"Timeout while blocking IP {ip_address}"
            )
        except Exception as e:
            return FirewallBlockResponse(
                success=False,
                message=f"Error blocking IP {ip_address}: {str(e)}"
            )
    
    async def unblock_ip_address(self, ip_address: str) -> FirewallBlockResponse:
        """Unblock an IP address using the firewall API"""
        try:
            async with httpx.AsyncClient() as client:
                headers = {
                    "Authorization": f"Bearer {self.firewall_api_key}",
                    "Content-Type": "application/json"
                }
                
                response = await client.delete(
                    f"{self.firewall_api_url}/block/{ip_address}",
                    headers=headers,
                    timeout=30.0
                )
                
                if response.status_code == 200:
                    return FirewallBlockResponse(
                        success=True,
                        message=f"Successfully unblocked IP {ip_address}"
                    )
                else:
                    return FirewallBlockResponse(
                        success=False,
                        message=f"Firewall API error: {response.status_code} - {response.text}"
                    )
        
        except httpx.TimeoutException:
            return FirewallBlockResponse(
                success=False,
                message=f"Timeout while unblocking IP {ip_address}"
            )
        except Exception as e:
            return FirewallBlockResponse(
                success=False,
                message=f"Error unblocking IP {ip_address}: {str(e)}"
            )
    
    async def get_block_status(self, ip_address: str) -> Dict[str, Any]:
        """Get the current block status of an IP address"""
        try:
            async with httpx.AsyncClient() as client:
                headers = {
                    "Authorization": f"Bearer {self.firewall_api_key}",
                    "Content-Type": "application/json"
                }
                
                response = await client.get(
                    f"{self.firewall_api_url}/block/{ip_address}",
                    headers=headers,
                    timeout=30.0
                )
                
                if response.status_code == 200:
                    return response.json()
                else:
                    return {"error": f"Firewall API error: {response.status_code}"}
        
        except Exception as e:
            return {"error": f"Error getting block status: {str(e)}"}
    
    async def simulate_firewall_api(self, ip_address: str, action: str = "block") -> FirewallBlockResponse:
        """Simulate firewall API for testing purposes"""
        # This is a mock implementation for development/testing
        if action == "block":
            return FirewallBlockResponse(
                success=True,
                block_id=f"block_{ip_address}_{datetime.now().timestamp()}",
                message=f"Simulated block of IP {ip_address}"
            )
        elif action == "unblock":
            return FirewallBlockResponse(
                success=True,
                message=f"Simulated unblock of IP {ip_address}"
            )
        else:
            return FirewallBlockResponse(
                success=False,
                message=f"Unknown action: {action}"
            )

# Global instance
remediation_service = RemediationService()
