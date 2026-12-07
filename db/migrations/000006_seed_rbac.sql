INSERT INTO roles (role_id, code, name, description) VALUES (1, 'OWNER', 'Owner', 'Owns and can transfer the organization')
/
INSERT INTO roles (role_id, code, name, description) VALUES (2, 'ADMIN', 'Administrator', 'Manages the organization and its analysts and viewers')
/
INSERT INTO roles (role_id, code, name, description) VALUES (3, 'ANALYST', 'Analyst', 'Reads and analyzes organization data')
/
INSERT INTO roles (role_id, code, name, description) VALUES (4, 'VIEWER', 'Viewer', 'Reads organization data')
/

INSERT INTO permissions (permission_id, code, description) VALUES (1, 'organization:read', 'Read organization organization')
/
INSERT INTO permissions (permission_id, code, description) VALUES (2, 'organization:update', 'Update organization organization')
/
INSERT INTO permissions (permission_id, code, description) VALUES (3, 'organization:delete', 'Delete organization organization')
/
INSERT INTO permissions (permission_id, code, description) VALUES (4, 'members:read', 'Read organization members')
/
INSERT INTO permissions (permission_id, code, description) VALUES (5, 'members:manage', 'Manage organization members')
/
INSERT INTO permissions (permission_id, code, description) VALUES (6, 'roles:assign', 'Assign organization roles')
/
INSERT INTO permissions (permission_id, code, description) VALUES (7, 'ownership:transfer', 'Transfer organization ownership')
/
INSERT INTO permissions (permission_id, code, description) VALUES (8, 'logs:read', 'Read organization logs')
/
INSERT INTO permissions (permission_id, code, description) VALUES (9, 'logs:export', 'Export organization logs')
/
INSERT INTO permissions (permission_id, code, description) VALUES (10, 'anomalies:read', 'Read organization anomalies')
/
INSERT INTO permissions (permission_id, code, description) VALUES (11, 'incidents:investigate', 'Investigate organization incidents')
/
INSERT INTO permissions (permission_id, code, description) VALUES (12, 'reports:generate', 'Generate organization reports')
/
INSERT INTO permissions (permission_id, code, description) VALUES (13, 'reports:export', 'Export organization reports')
/
INSERT INTO permissions (permission_id, code, description) VALUES (14, 'webmorph:use', 'Use organization webmorph')
/
INSERT INTO permissions (permission_id, code, description) VALUES (15, 'preferences:manage', 'Manage organization preferences')
/
INSERT INTO permissions (permission_id, code, description) VALUES (16, 'api_keys:read', 'Read organization api keys')
/
INSERT INTO permissions (permission_id, code, description) VALUES (17, 'api_keys:manage', 'Manage organization api keys')
/
INSERT INTO permissions (permission_id, code, description) VALUES (18, 'audit:read', 'Read organization audit')
/
INSERT INTO permissions (permission_id, code, description) VALUES (19, 'billing:manage', 'Manage organization billing')
/

INSERT INTO role_permissions (role_id, permission_id)
  SELECT 1, permission_id FROM permissions WHERE permission_id IN (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19)
/

INSERT INTO role_permissions (role_id, permission_id)
  SELECT 2, permission_id FROM permissions WHERE permission_id IN (1, 2, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18)
/

INSERT INTO role_permissions (role_id, permission_id)
  SELECT 3, permission_id FROM permissions WHERE permission_id IN (1, 8, 9, 10, 11, 12, 13, 14, 15)
/

INSERT INTO role_permissions (role_id, permission_id)
  SELECT 4, permission_id FROM permissions WHERE permission_id IN (1, 8, 10, 14, 15)
/
