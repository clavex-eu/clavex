ALTER TABLE authorization_codes DROP COLUMN federation_provenance;
DROP TABLE federated_identity_enrollments;
DROP TABLE federated_identity_bindings;
DROP TABLE federation_authority;
DROP TABLE federation_providers;
ALTER TABLE users DROP CONSTRAINT federated_user_scope;
ALTER TABLE oidc_clients DROP CONSTRAINT federated_client_scope;
