\getenv viewer_password VIEWER_PASSWORD
CREATE ROLE demo_reader LOGIN PASSWORD :'viewer_password';
-- Only grant access to these two objects when the mapper creates them.
