@echo off
REM Generate self-signed SSL certificates for development/testing
REM WARNING: These are for development only, not for production use

echo Generating self-signed SSL certificates for development...

REM Create certs directory if it doesn't exist
if not exist "certs" mkdir certs

REM Check if OpenSSL is available
openssl version >nul 2>&1
if errorlevel 1 (
    echo ERROR: OpenSSL is not installed or not in PATH
    echo Please install OpenSSL and ensure it's available in your PATH
    pause
    exit /b 1
)

REM Generate private key
echo Generating private key...
openssl genrsa -out certs\key.pem 2048
if errorlevel 1 (
    echo ERROR: Failed to generate private key
    pause
    exit /b 1
)

REM Generate certificate signing request
echo Generating certificate signing request...
openssl req -new -key certs\key.pem -out certs\cert.csr -subj "/C=US/ST=State/L=City/O=Organization/OU=IT/CN=localhost"
if errorlevel 1 (
    echo ERROR: Failed to generate certificate signing request
    pause
    exit /b 1
)

REM Generate self-signed certificate
echo Generating self-signed certificate...
openssl x509 -req -in certs\cert.csr -signkey certs\key.pem -out certs\cert.pem -days 365
if errorlevel 1 (
    echo ERROR: Failed to generate self-signed certificate
    pause
    exit /b 1
)

REM Clean up CSR file
del certs\cert.csr

echo SSL certificates generated successfully!
echo Certificate files:
echo   Private key: certs\key.pem
echo   Certificate: certs\cert.pem
echo.
echo WARNING: These are self-signed certificates for development only!
echo Do not use in production environments.
echo.
pause
