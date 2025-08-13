#!/bin/bash

# Generate self-signed SSL certificates for development/testing
# WARNING: These are for development only, not for production use

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${YELLOW}Generating self-signed SSL certificates for development...${NC}"

# Create certs directory if it doesn't exist
mkdir -p certs

# Generate private key
echo -e "${GREEN}Generating private key...${NC}"
openssl genrsa -out certs/key.pem 2048

# Generate certificate signing request
echo -e "${GREEN}Generating certificate signing request...${NC}"
openssl req -new -key certs/key.pem -out certs/cert.csr -subj "/C=US/ST=State/L=City/O=Organization/OU=IT/CN=localhost"

# Generate self-signed certificate
echo -e "${GREEN}Generating self-signed certificate...${NC}"
openssl x509 -req -in certs/cert.csr -signkey certs/key.pem -out certs/cert.pem -days 365

# Clean up CSR file
rm certs/cert.csr

# Set proper permissions
chmod 600 certs/key.pem
chmod 644 certs/cert.pem

echo -e "${GREEN}SSL certificates generated successfully!${NC}"
echo -e "${YELLOW}Certificate files:${NC}"
echo -e "  Private key: ${GREEN}certs/key.pem${NC}"
echo -e "  Certificate: ${GREEN}certs/cert.pem${NC}"
echo -e "${YELLOW}WARNING: These are self-signed certificates for development only!${NC}"
echo -e "${YELLOW}Do not use in production environments.${NC}"
