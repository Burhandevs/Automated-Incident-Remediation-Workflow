#!/bin/bash

# Incident Resolver Service Deployment Script
# For Linux servers

set -e

# Configuration
SERVICE_NAME="incident-resolver"
SERVICE_USER="incident"
SERVICE_GROUP="incident"
INSTALL_DIR="/opt/incident-resolver"
SERVICE_FILE="/etc/systemd/system/incident-resolver.service"
LOG_DIR="/var/log/incident-resolver"
CONFIG_DIR="/etc/incident-resolver"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Logging function
log() {
    echo -e "${GREEN}[$(date +'%Y-%m-%d %H:%M:%S')] $1${NC}"
}

error() {
    echo -e "${RED}[ERROR] $1${NC}" >&2
}

warn() {
    echo -e "${YELLOW}[WARNING] $1${NC}"
}

info() {
    echo -e "${BLUE}[INFO] $1${NC}"
}

# Check if running as root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        error "This script must be run as root"
        exit 1
    fi
}

# Check system requirements
check_requirements() {
    log "Checking system requirements..."
    
    # Check Python version
    if ! command -v python3 &> /dev/null; then
        error "Python 3 is not installed"
        exit 1
    fi
    
    python_version=$(python3 --version | cut -d' ' -f2 | cut -d'.' -f1,2)
    if [[ $(echo "$python_version >= 3.8" | bc -l) -eq 0 ]]; then
        error "Python 3.8 or higher is required (found: $python_version)"
        exit 1
    fi
    
    # Check Docker
    if ! command -v docker &> /dev/null; then
        error "Docker is not installed"
        exit 1
    fi
    
    # Check Docker Compose
    if ! command -v docker-compose &> /dev/null; then
        error "Docker Compose is not installed"
        exit 1
    fi
    
    log "System requirements satisfied"
}

# Create service user and directories
setup_user_and_dirs() {
    log "Setting up service user and directories..."
    
    # Create service user if it doesn't exist
    if ! id "$SERVICE_USER" &>/dev/null; then
        useradd --system --shell /bin/false --home-dir "$INSTALL_DIR" "$SERVICE_USER"
        log "Created service user: $SERVICE_USER"
    fi
    
    # Create service group if it doesn't exist
    if ! getent group "$SERVICE_GROUP" &>/dev/null; then
        groupadd "$SERVICE_GROUP"
        log "Created service group: $SERVICE_GROUP"
    fi
    
    # Add user to group
    usermod -a -G "$SERVICE_GROUP" "$SERVICE_USER"
    
    # Create directories
    mkdir -p "$INSTALL_DIR" "$LOG_DIR" "$CONFIG_DIR"
    
    # Set ownership
    chown -R "$SERVICE_USER:$SERVICE_GROUP" "$INSTALL_DIR" "$LOG_DIR" "$CONFIG_DIR"
    chmod 755 "$INSTALL_DIR" "$LOG_DIR" "$CONFIG_DIR"
    
    log "User and directories setup completed"
}

# Install service files
install_service() {
    log "Installing service files..."
    
    # Copy application files
    cp -r . "$INSTALL_DIR/"
    chown -R "$SERVICE_USER:$SERVICE_GROUP" "$INSTALL_DIR"
    
    # Create systemd service file
    cat > "$SERVICE_FILE" << EOF
[Unit]
Description=Incident Resolver Service
After=docker.service postgresql.service
Requires=docker.service
Wants=postgresql.service

[Service]
Type=oneshot
RemainAfterExit=yes
User=$SERVICE_USER
Group=$SERVICE_GROUP
WorkingDirectory=$INSTALL_DIR
ExecStart=/usr/bin/docker-compose up -d
ExecStop=/usr/bin/docker-compose down
ExecReload=/usr/bin/docker-compose restart
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
    
    # Reload systemd
    systemctl daemon-reload
    
    log "Service files installed"
}

# Configure environment
configure_environment() {
    log "Configuring environment..."
    
    # Copy environment file if it exists
    if [[ -f "env.example" ]]; then
        cp env.example "$CONFIG_DIR/.env"
        chown "$SERVICE_USER:$SERVICE_GROUP" "$CONFIG_DIR/.env"
        chmod 600 "$CONFIG_DIR/.env"
        
        warn "Please edit $CONFIG_DIR/.env with your configuration values"
        warn "Especially update the SECRET_KEY and API keys"
    fi
    
    # Create logs directory
    mkdir -p "$LOG_DIR"
    chown "$SERVICE_USER:$SERVICE_GROUP" "$LOG_DIR"
    
    log "Environment configuration completed"
}

# Setup SSL certificates
setup_ssl() {
    log "Setting up SSL certificates..."
    
    if [[ -f "scripts/generate-ssl-certs.sh" ]]; then
        chmod +x scripts/generate-ssl-certs.sh
        ./scripts/generate-ssl-certs.sh
        
        # Copy certificates to config directory
        if [[ -d "certs" ]]; then
            cp -r certs "$CONFIG_DIR/"
            chown -R "$SERVICE_USER:$SERVICE_GROUP" "$CONFIG_DIR/certs"
            chmod 600 "$CONFIG_DIR/certs/key.pem"
            chmod 644 "$CONFIG_DIR/certs/cert.pem"
        fi
    else
        warn "SSL certificate generation script not found"
        warn "Please generate SSL certificates manually or update the configuration"
    fi
}

# Start and enable service
start_service() {
    log "Starting and enabling service..."
    
    # Enable service
    systemctl enable "$SERVICE_NAME"
    
    # Start service
    systemctl start "$SERVICE_NAME"
    
    # Check status
    sleep 5
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        log "Service started successfully"
    else
        error "Service failed to start"
        systemctl status "$SERVICE_NAME"
        exit 1
    fi
}

# Main deployment function
main() {
    log "Starting Incident Resolver Service deployment..."
    
    check_root
    check_requirements
    setup_user_and_dirs
    install_service
    configure_environment
    setup_ssl
    start_service
    
    log "Deployment completed successfully!"
    log "Service is running and enabled"
    log "Check status with: systemctl status $SERVICE_NAME"
    log "View logs with: journalctl -u $SERVICE_NAME -f"
    log "Access API at: http://localhost:8000"
    log "API documentation at: http://localhost:8000/docs"
}

# Run main function
main "$@"
