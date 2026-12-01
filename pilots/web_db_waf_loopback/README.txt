SecureOps WEB/DB/WAF loopback pilot
Scope: isolated Rocky9.8 lab, Apache+PHP-FPM+PDO MySQL+ModSecurity.
Standalone pilot; no imports from C frozen checks/Bridge or D/E orchestration.
Do not treat these files as an automatic deployment script.

Actual evidence reviewed2026-11-30:
HTTP health200 -> fixed table SELECT200 -> custom WAF marker403 -> health200.
WAF ID1001001 correlated with request/client/time in server logs.
127.0.0.1:80 only; DB via local Unix socket. ExistingFTPS/DB/SSH/firewall checks passed.
The real deployment and console operations were performed by A; C reviewed returned evidence.
No DMZ->INT integration, HTTPS, CRS or broad attack-defense validation.
httpd/php-fpm were started, not enabled. No automatic runtime activation in this repository.

Files:
index.php: GET health or fixed read-only fixture query; credentials outside DocumentRoot.
verify_web.py: explicit opt-in fixed loopback requests, local evidence; no retries or redirects.
waf-marker.REVIEW_ONLY.conf: reviewed location-scoped rule candidate, requires module/config validation.
schema.REVIEW_ONLY.sql: admin-only fixture example, not executed by the app.
db-config.EXAMPLE.json: null placeholders, not usable credentials.
test_verify_web.py: local injected unit checks. Prior6PASS, no real HTTP/DB/WAF execution here.

Runtime prerequisites:
Confirm installed PHP PDO MySQL, actual DB socket, application account SELECT on one table,
private root-owned config at/etc/secureops-webpilot/db.json with agreed web-worker read access,
labels/SELinux/backup/recovery and exact listener before real execution.
No secrets/keys/passwords/database dumps/VM files/private evidence are included.
Use existing system security policy; no global weakening or network opening.
PHP syntax and installed engine compatibility were checked in A's executed deployment evidence;
this submission was not independently run on a VM by C.

Local test command: python -B -m unittest -v test_verify_web (from this directory).
Actual probe: python3 -B verify_web.py --execute --agreement-reference <agreed_record>
Reference is a record, not authenticated approval. WAF audit correlation remains mandatory.
Do not publish returned evidence without separate redaction review.
