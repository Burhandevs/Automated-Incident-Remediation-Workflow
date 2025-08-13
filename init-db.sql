-- Initialize database with default client credentials
-- This is for development/testing purposes only
-- In production, use proper credential management

-- Create default client credential (for testing)
-- Password: test-client-secret (hashed with bcrypt)
INSERT INTO client_credentials (client_id, client_secret_hash, is_active, created_at)
VALUES (
    'test-client',
    'test-client-secret',  -- In production, use proper bcrypt hash
    true,
    NOW()
);

-- Create additional test client
INSERT INTO client_credentials (client_id, client_secret_hash, is_active, created_at)
VALUES (
    'security-monitor',
    'security-monitor-secret',  -- In production, use proper bcrypt hash
    true,
    NOW()
);
