CREATE UNIQUE INDEX memberships_active_owner_uk ON memberships (
  CASE WHEN status = 'ACTIVE' AND role_id = 1 THEN organization_id END
)
/
