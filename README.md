# Incident Resolver Service

An automated security incident remediation service that integrates with threat intelligence feeds and performs automated remediation actions.

## Features

- **Incident Intake**: FastAPI endpoint for receiving security incidents
- **Threat Intelligence**: Integration with AbuseIPDB and VirusTotal APIs
- **Automated Remediation**: Automatic IP blocking for verified malicious IPs
- **OAuth2 Authentication**: Secure client credentials flow
- **PostgreSQL Database**: Persistent storage for incidents and remediations
- **SSL/TLS Support**: Secure communication with self-signed certificates
- **Comprehensive Logging**: Request logging with IP addresses and timestamps
- **Docker Support**: Containerized deployment with Docker Compose
- **CI/CD Pipeline**: GitHub Actions workflow with testing and deployment

## Architecture

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Security      │    │   Incident       │    │   Threat        │
│   Monitoring    │───▶│   Resolver       │───▶│   Intelligence  │
│   System        │    │   Service        │    │   APIs          │
└─────────────────┘    └──────────────────┘    └─────────────────┘
                                │
                                ▼
                       ┌──────────────────┐    ┌─────────────────┐
                       │   PostgreSQL     │    │   Firewall      │
                       │   Database       │    │   API           │
                       └──────────────────┘    └─────────────────┘
```

## Quick Start

### Prerequisites

- Python 3.8+
- Docker and Docker Compose
- PostgreSQL (or use the provided Docker setup)
- API keys for AbuseIPDB and/or VirusTotal (optional)

### Using Docker Compose (Recommended)

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd incident-resolver
   ```

2. **Generate SSL certificates**
   ```bash
   chmod +x scripts/generate-ssl-certs.sh
   ./scripts/generate-ssl-certs.sh
   ```

3. **Configure environment variables**
   ```bash
   cp env.example .env
   # Edit .env with your configuration
   ```

4. **Start the services**
   ```bash
   docker-compose up -d
   ```

5. **Verify the service**
   ```bash
   curl http://localhost:8000/health
   ```

### Manual Installation

1. **Install Python dependencies**
   ```bash
   pip install -r requirements.txt
   ```

2. **Set up PostgreSQL database**
   ```bash
   # Create database and user
   createdb incident_db
   createuser incident_user
   psql -d incident_db -c "ALTER USER incident_user WITH PASSWORD 'incident_password';"
   psql -d incident_db -c "GRANT ALL PRIVILEGES ON DATABASE incident_db TO incident_user;"
   ```

3. **Configure environment variables**
   ```bash
   cp env.example .env
   # Edit .env with your database and API configuration
   ```

4. **Run the service**
   ```bash
   python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
   ```

## API Usage

### Authentication

The service uses OAuth2 client credentials flow. First, obtain an access token:

```bash
curl -X POST "http://localhost:8000/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "username=test-client&password=test-client-secret"
```

### Creating an Incident

```bash
curl -X POST "http://localhost:8000/incident" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "incident_type": "malicious_ip",
    "source_ip": "192.168.1.100",
    "description": "Suspicious activity detected",
    "severity": "high"
  }'
```

### Listing Incidents

```bash
curl -X GET "http://localhost:8000/incidents" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

### Viewing Remediations

```bash
curl -X GET "http://localhost:8000/remediations" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

### Manual Remediation Trigger

```bash
curl -X POST "http://localhost:8000/remediation/1/trigger?action_type=ip_block" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

## Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `DATABASE_URL` | PostgreSQL connection string | `postgresql://incident_user:incident_password@localhost:5432/incident_db` |
| `SECRET_KEY` | JWT signing key | `your-secret-key-here-change-in-production` |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API key | None |
| `VIRUSTOTAL_API_KEY` | VirusTotal API key | None |
| `FIREWALL_API_URL` | Firewall API endpoint | `http://localhost:8080` |
| `SSL_ENABLED` | Enable SSL/TLS | `true` |
| `SSL_CERT_FILE` | SSL certificate path | `./certs/cert.pem` |
| `SSL_KEY_FILE` | SSL private key path | `./certs/key.pem` |

### Database Schema

The service creates three main tables:

- **`incidents`**: Stores security incident information
- **`remediations`**: Tracks remediation actions taken
- **`client_credentials`**: Manages OAuth2 client credentials

## Development

### Running Tests

```bash
# Install test dependencies
pip install pytest pytest-asyncio pytest-cov

# Run tests
pytest

# Run with coverage
pytest --cov=app --cov-report=html
```

### Code Quality

```bash
# Linting
flake8 app/

# Code formatting
black app/
```

### Local Development

```bash
# Start PostgreSQL
docker-compose up -d postgres

# Run the service in development mode
DEBUG=true python -m uvicorn app.main:app --reload
```

## Deployment

### Linux Server Deployment

Use the provided deployment script:

```bash
sudo chmod +x scripts/deploy.sh
sudo ./scripts/deploy.sh
```

### Docker Deployment

```bash
# Build and run
docker build -t incident-resolver .
docker run -d -p 8000:8000 --name incident-resolver incident-resolver

# Or use Docker Compose
docker-compose up -d
```

### Production Considerations

1. **Security**
   - Change default SECRET_KEY
   - Use proper SSL certificates
   - Configure firewall rules
   - Implement rate limiting

2. **Monitoring**
   - Set up log aggregation
   - Monitor database performance
   - Health check endpoints
   - Metrics collection

3. **Scaling**
   - Use load balancer
   - Database connection pooling
   - Horizontal scaling with multiple instances

## API Documentation

Once the service is running, you can access:

- **Interactive API docs**: http://localhost:8000/docs
- **ReDoc documentation**: http://localhost:8000/redoc
- **OpenAPI schema**: http://localhost:8000/openapi.json

## Threat Intelligence Integration

### AbuseIPDB

The service integrates with AbuseIPDB to check IP reputation:

```python
# Example response
{
  "is_malicious": true,
  "confidence_score": 0.85,
  "threat_type": "malicious_ip",
  "additional_info": {
    "source": "AbuseIPDB",
    "abuse_confidence_score": 85,
    "country_code": "US",
    "usage_type": "Data Center"
  }
}
```

### VirusTotal

VirusTotal integration provides additional threat context:

```python
# Example response
{
  "is_malicious": true,
  "confidence_score": 0.75,
  "threat_type": "malicious_ip",
  "additional_info": {
    "source": "VirusTotal",
    "positives": 15,
    "total": 20,
    "detection_ratio": 0.75
  }
}
```

## Remediation Actions

### Automatic Remediation

When an incident is classified as malicious:

1. Threat intelligence verification
2. Automatic IP blocking via firewall API
3. Remediation record creation
4. Status tracking and logging

### Manual Remediation

Security analysts can manually trigger remediation:

```bash
# Block IP manually
curl -X POST "http://localhost:8000/remediation/1/trigger?action_type=ip_block" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

## Logging

The service logs all requests with:

- Client IP address
- Timestamp
- Request method and path
- Response status and processing time
- Authentication status

Log format:
```
2024-01-01 12:00:00 - app.main - INFO - Request: POST /incident from 192.168.1.100
2024-01-01 12:00:01 - app.main - INFO - Response: 200 in 0.150s
```

## Troubleshooting

### Common Issues

1. **Database Connection Error**
   - Verify PostgreSQL is running
   - Check connection string in `.env`
   - Ensure database and user exist

2. **Authentication Failures**
   - Verify client credentials in database
   - Check JWT token expiration
   - Ensure proper Authorization header

3. **SSL Certificate Issues**
   - Regenerate certificates: `./scripts/generate-ssl-certs.sh`
   - Check file permissions
   - Verify certificate paths in configuration

4. **Threat Intelligence API Errors**
   - Verify API keys are set
   - Check API rate limits
   - Ensure network connectivity

### Debug Mode

Enable debug mode for detailed logging:

```bash
DEBUG=true LOG_LEVEL=DEBUG python -m uvicorn app.main:app --reload
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Ensure all tests pass
6. Submit a pull request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Support

For support and questions:

- Create an issue in the GitHub repository
- Check the API documentation at `/docs`
- Review the logs for error details
- Ensure all dependencies are properly installed

## Security

- Report security vulnerabilities to the maintainers
- Never commit API keys or secrets
- Use proper authentication in production
- Regularly update dependencies
- Monitor for suspicious activity
