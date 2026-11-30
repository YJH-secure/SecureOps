-- ADMIN review only, not executed by the application.
-- STOP if this database already exists. No IF NOT EXISTS / DROP / overwrite.
CREATE DATABASE secureops_web_demo CHARACTER SET utf8mb4;
CREATE TABLE secureops_web_demo.probe_status (
    id INT PRIMARY KEY,
    marker VARCHAR(64) NOT NULL
);
INSERT INTO secureops_web_demo.probe_status (id, marker)
VALUES (1, 'secureops-db-read-v1');
-- Account/password creation is separately reviewed and performed privately.
-- Local-socket candidate only, after account host and authentication are checked:
-- GRANT SELECT ON secureops_web_demo.probe_status TO 'secureops_web_ro'@'localhost';
