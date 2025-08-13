import httpx
import os
from typing import Optional, Dict, Any
from dotenv import load_dotenv
from .schemas import ThreatIntelligenceResponse

load_dotenv()

class ThreatIntelligenceService:
    def __init__(self):
        self.abuseipdb_api_key = os.getenv("ABUSEIPDB_API_KEY")
        self.virustotal_api_key = os.getenv("VIRUSTOTAL_API_KEY")
        self.abuseipdb_base_url = "https://api.abuseipdb.com/api/v2"
        self.virustotal_base_url = "https://www.virustotal.com/vtapi/v2"
    
    async def check_ip_reputation(self, ip_address: str) -> ThreatIntelligenceResponse:
        """Check IP reputation using multiple threat intelligence sources"""
        results = []
        
        # Check AbuseIPDB
        if self.abuseipdb_api_key:
            abuseipdb_result = await self._check_abuseipdb(ip_address)
            if abuseipdb_result:
                results.append(abuseipdb_result)
        
        # Check VirusTotal
        if self.virustotal_api_key:
            virustotal_result = await self._check_virustotal(ip_address)
            if virustotal_result:
                results.append(virustotal_result)
        
        # Aggregate results
        if not results:
            return ThreatIntelligenceResponse(
                is_malicious=False,
                confidence_score=0.0,
                threat_type="unknown",
                additional_info={"message": "No threat intelligence data available"}
            )
        
        # Calculate aggregate score
        total_score = sum(r.confidence_score for r in results)
        avg_score = total_score / len(results)
        is_malicious = any(r.is_malicious for r in results)
        
        # Determine threat type
        threat_types = [r.threat_type for r in results if r.threat_type]
        threat_type = threat_types[0] if threat_types else "unknown"
        
        return ThreatIntelligenceResponse(
            is_malicious=is_malicious,
            confidence_score=avg_score,
            threat_type=threat_type,
            additional_info={
                "sources": len(results),
                "individual_results": [r.dict() for r in results]
            }
        )
    
    async def _check_abuseipdb(self, ip_address: str) -> Optional[ThreatIntelligenceResponse]:
        """Check IP reputation using AbuseIPDB API"""
        try:
            async with httpx.AsyncClient() as client:
                headers = {
                    "Accept": "application/json",
                    "Key": self.abuseipdb_api_key
                }
                
                params = {
                    "ipAddress": ip_address,
                    "maxAgeInDays": "90"
                }
                
                response = await client.get(
                    f"{self.abuseipdb_base_url}/check",
                    headers=headers,
                    params=params
                )
                
                if response.status_code == 200:
                    data = response.json()
                    result = data.get("data", {})
                    
                    abuse_confidence_score = result.get("abuseConfidenceScore", 0)
                    is_malicious = abuse_confidence_score > 50
                    
                    return ThreatIntelligenceResponse(
                        is_malicious=is_malicious,
                        confidence_score=abuse_confidence_score / 100.0,
                        threat_type="malicious_ip" if is_malicious else "clean_ip",
                        additional_info={
                            "source": "AbuseIPDB",
                            "abuse_confidence_score": abuse_confidence_score,
                            "country_code": result.get("countryCode"),
                            "usage_type": result.get("usageType"),
                            "isp": result.get("isp")
                        }
                    )
        except Exception as e:
            print(f"AbuseIPDB API error: {e}")
        
        return None
    
    async def _check_virustotal(self, ip_address: str) -> Optional[ThreatIntelligenceResponse]:
        """Check IP reputation using VirusTotal API"""
        try:
            async with httpx.AsyncClient() as client:
                params = {
                    "apikey": self.virustotal_api_key,
                    "ip": ip_address
                }
                
                response = await client.get(
                    f"{self.virustotal_base_url}/ip-address/report",
                    params=params
                )
                
                if response.status_code == 200:
                    data = response.json()
                    
                    # Check if IP is detected as malicious
                    positives = data.get("positives", 0)
                    total = data.get("total", 0)
                    
                    if total > 0:
                        detection_ratio = positives / total
                        is_malicious = detection_ratio > 0.1  # More than 10% detection rate
                        
                        return ThreatIntelligenceResponse(
                            is_malicious=is_malicious,
                            confidence_score=detection_ratio,
                            threat_type="malicious_ip" if is_malicious else "clean_ip",
                            additional_info={
                                "source": "VirusTotal",
                                "positives": positives,
                                "total": total,
                                "detection_ratio": detection_ratio,
                                "country": data.get("country"),
                                "as_owner": data.get("as_owner")
                            }
                        )
        except Exception as e:
            print(f"VirusTotal API error: {e}")
        
        return None

# Global instance
threat_intelligence_service = ThreatIntelligenceService()
