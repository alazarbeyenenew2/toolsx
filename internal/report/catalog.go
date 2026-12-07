package report

// VulnType is a template for a common vulnerability class. Selecting it in
// the UI pre-fills classification and boilerplate the tester then adapts.
type VulnType struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    string   `json:"severity"`
	CVSSVector  string   `json:"cvss_vector"`
	CWE         string   `json:"cwe"`
	OWASP       string   `json:"owasp"`
	Description string   `json:"description"`
	Impact      string   `json:"impact"`
	Remediation string   `json:"remediation"`
	References  []string `json:"references"`
}

const (
	a01 = "A01:2021 Broken Access Control"
	a02 = "A02:2021 Cryptographic Failures"
	a03 = "A03:2021 Injection"
	a04 = "A04:2021 Insecure Design"
	a05 = "A05:2021 Security Misconfiguration"
	a06 = "A06:2021 Vulnerable and Outdated Components"
	a07 = "A07:2021 Identification and Authentication Failures"
	a08 = "A08:2021 Software and Data Integrity Failures"
	a10 = "A10:2021 Server-Side Request Forgery"
)

// Catalog lists the built-in vulnerability types.
var Catalog = []VulnType{
	{ID: "sqli", Name: "SQL Injection", Severity: "critical", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", CWE: "CWE-89", OWASP: a03,
		Description: "User-controlled input is concatenated into a SQL statement without parameterisation, allowing an attacker to change the structure of the query.",
		Impact:      "An attacker can read, modify or delete database contents, bypass authentication and, depending on the database configuration, execute commands on the database server.",
		Remediation: "Use parameterised queries (prepared statements) or a safe ORM API for all database access. Validate input against an allow-list, apply least privilege to the database account and suppress detailed database errors in responses.",
		References:  []string{"https://owasp.org/Top10/A03_2021-Injection/", "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html", "https://cwe.mitre.org/data/definitions/89.html"}},
	{ID: "xss-reflected", Name: "Cross-Site Scripting (Reflected)", Severity: "medium", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", CWE: "CWE-79", OWASP: a03,
		Description: "Input from the request is reflected in the response without context-appropriate output encoding, so script supplied in a crafted link executes in the victim's browser.",
		Impact:      "An attacker who convinces a user to open a crafted link can run script in the application's origin: steal session tokens, perform actions as the user or alter page content.",
		Remediation: "Encode all untrusted data for its output context (HTML, attribute, JavaScript, URL), prefer frameworks that auto-escape, and deploy a restrictive Content-Security-Policy as defence in depth.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html", "https://cwe.mitre.org/data/definitions/79.html"}},
	{ID: "xss-stored", Name: "Cross-Site Scripting (Stored)", Severity: "high", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N", CWE: "CWE-79", OWASP: a03,
		Description: "Data submitted by one user is stored and later rendered to other users without output encoding, so injected script runs whenever the affected page is viewed.",
		Impact:      "Script executes for every user who views the affected content, enabling session theft, account takeover and actions on behalf of users (including administrators) without further interaction.",
		Remediation: "Encode stored data on output for its rendering context, sanitise rich text with a vetted HTML sanitiser, and deploy a restrictive Content-Security-Policy.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html", "https://cwe.mitre.org/data/definitions/79.html"}},
	{ID: "xss-dom", Name: "Cross-Site Scripting (DOM-based)", Severity: "medium", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", CWE: "CWE-79", OWASP: a03,
		Description: "Client-side JavaScript writes attacker-controllable data (for example from location.hash) into a dangerous sink such as innerHTML or eval.",
		Impact:      "Script supplied by the attacker runs in the victim's browser in the application's origin.",
		Remediation: "Avoid dangerous sinks; use textContent or safe DOM APIs, sanitise HTML with a vetted library before insertion, and enable Trusted Types where supported.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html"}},
	{ID: "idor", Name: "Insecure Direct Object Reference (IDOR)", Severity: "high", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", CWE: "CWE-639", OWASP: a01,
		Description: "The application uses an identifier supplied by the client to access an object without verifying that the authenticated user is authorised to access that object.",
		Impact:      "An authenticated attacker can read or modify other users' data by changing identifiers in requests.",
		Remediation: "Enforce object-level authorisation on the server for every request, derive ownership from the session rather than client input, and add automated tests for horizontal access control.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html", "https://cwe.mitre.org/data/definitions/639.html"}},
	{ID: "bac", Name: "Broken Access Control (Privilege Escalation)", Severity: "high", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", CWE: "CWE-285", OWASP: a01,
		Description: "Functionality intended for privileged roles can be reached by lower-privileged users because authorisation is not enforced server-side.",
		Impact:      "Users can perform administrative actions or access restricted data beyond their role.",
		Remediation: "Enforce role-based authorisation centrally on the server for every endpoint, deny by default, and do not rely on hidden UI elements or client-side checks.",
		References:  []string{"https://owasp.org/Top10/A01_2021-Broken_Access_Control/", "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html"}},
	{ID: "csrf", Name: "Cross-Site Request Forgery (CSRF)", Severity: "medium", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", CWE: "CWE-352", OWASP: a01,
		Description: "A state-changing request is accepted without an unpredictable token or other origin check, so a third-party site can make a victim's browser submit it with the victim's session.",
		Impact:      "An attacker can perform state-changing actions (for example changing account details) as a logged-in victim who visits a malicious page.",
		Remediation: "Require anti-CSRF tokens (synchroniser or double-submit) on state-changing requests, set SameSite=Lax or Strict on session cookies and verify the Origin header.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html", "https://cwe.mitre.org/data/definitions/352.html"}},
	{ID: "ssrf", Name: "Server-Side Request Forgery (SSRF)", Severity: "high", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", CWE: "CWE-918", OWASP: a10,
		Description: "The server fetches a URL supplied by the user without restricting the destination, allowing requests to internal services.",
		Impact:      "An attacker can reach internal-only services and cloud metadata endpoints, potentially obtaining credentials and pivoting into the internal network.",
		Remediation: "Validate destinations against an allow-list, resolve and check IP addresses at connection time (blocking private, loopback and link-local ranges), disable redirects for server-side fetches and isolate the fetching component.",
		References:  []string{"https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/", "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"}},
	{ID: "cmdi", Name: "OS Command Injection", Severity: "critical", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", CWE: "CWE-78", OWASP: a03,
		Description: "User input is passed to an operating system shell without proper neutralisation, allowing additional commands to be executed.",
		Impact:      "An attacker can execute arbitrary commands with the privileges of the application, typically leading to full compromise of the host.",
		Remediation: "Avoid invoking shells; use library APIs or pass arguments as an array without a shell. Validate input against a strict allow-list and run the service with least privilege.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html", "https://cwe.mitre.org/data/definitions/78.html"}},
	{ID: "path-traversal", Name: "Path Traversal / Local File Inclusion", Severity: "high", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", CWE: "CWE-22", OWASP: a01,
		Description: "A file path is built from user input without canonicalisation and containment checks, so sequences such as ../ reach files outside the intended directory.",
		Impact:      "An attacker can read sensitive files such as configuration, credentials or source code, and in some cases include files for execution.",
		Remediation: "Map user input to server-side identifiers instead of paths, canonicalise and verify the resolved path stays inside the base directory, and run with minimal file system permissions.",
		References:  []string{"https://owasp.org/www-community/attacks/Path_Traversal", "https://cwe.mitre.org/data/definitions/22.html"}},
	{ID: "xxe", Name: "XML External Entity (XXE)", Severity: "high", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L", CWE: "CWE-611", OWASP: a05,
		Description: "The XML parser processes external entity declarations in attacker-supplied documents.",
		Impact:      "An attacker can read local files, perform SSRF to internal systems or cause denial of service.",
		Remediation: "Disable DTD processing and external entity resolution in all XML parsers, or use a less complex data format such as JSON.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html"}},
	{ID: "auth-bypass", Name: "Authentication Bypass", Severity: "critical", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", CWE: "CWE-287", OWASP: a07,
		Description: "Protected functionality can be accessed without valid authentication because the authentication check is missing or can be circumvented.",
		Impact:      "Unauthenticated attackers can access protected data and functions, potentially as any user.",
		Remediation: "Enforce authentication centrally for every protected route on the server, deny by default and cover authentication logic with automated tests.",
		References:  []string{"https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/", "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"}},
	{ID: "weak-auth", Name: "Weak Authentication Controls (Brute Force / Password Policy)", Severity: "medium", CVSSVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N", CWE: "CWE-307", OWASP: a07,
		Description: "The login process does not limit repeated attempts and/or accepts weak passwords, making credential guessing practical.",
		Impact:      "Attackers can guess or stuff credentials to take over accounts.",
		Remediation: "Apply rate limiting and progressive delays per account and per source, support multi-factor authentication, enforce a minimum password length and check passwords against breached-password lists.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"}},
	{ID: "session", Name: "Insecure Session Management", Severity: "medium", CVSSVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N", CWE: "CWE-614", OWASP: a07,
		Description: "Session cookies lack protective attributes (Secure, HttpOnly, SameSite), are not rotated after login or are not invalidated on logout.",
		Impact:      "Session tokens are easier to steal or fixate, enabling account hijacking.",
		Remediation: "Set Secure, HttpOnly and SameSite on session cookies, issue a new session identifier after authentication, invalidate sessions server-side on logout and apply idle and absolute timeouts.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"}},
	{ID: "open-redirect", Name: "Open Redirect", Severity: "low", CVSSVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N", CWE: "CWE-601", OWASP: a01,
		Description: "The application redirects to a destination taken from a request parameter without validating it.",
		Impact:      "Attackers can craft links on the trusted domain that send users to malicious sites, aiding phishing or token leakage in OAuth flows.",
		Remediation: "Use server-side mappings or relative paths for redirects, or validate destinations against an allow-list of hosts.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"}},
	{ID: "file-upload", Name: "Unrestricted File Upload", Severity: "high", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", CWE: "CWE-434", OWASP: a04,
		Description: "Uploaded files are not validated for type and content and are stored where they can be executed or served from the application origin.",
		Impact:      "Attackers may upload executable content leading to remote code execution, or active content leading to stored XSS.",
		Remediation: "Validate file type by content, rename files, store uploads outside the web root or on a separate domain, set Content-Disposition: attachment and scan uploads.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html"}},
	{ID: "deserialization", Name: "Insecure Deserialization", Severity: "critical", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", CWE: "CWE-502", OWASP: a08,
		Description: "Untrusted data is deserialised with a mechanism that can instantiate arbitrary types.",
		Impact:      "Attackers can tamper with application logic or achieve remote code execution through gadget chains.",
		Remediation: "Do not deserialise untrusted data with native serialisers; use data-only formats such as JSON with strict schemas, and sign serialised data whose integrity matters.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html"}},
	{ID: "cors", Name: "CORS Misconfiguration", Severity: "medium", CVSSVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N", CWE: "CWE-942", OWASP: a05,
		Description: "The API reflects arbitrary origins in Access-Control-Allow-Origin while allowing credentials.",
		Impact:      "A malicious website visited by an authenticated user can read sensitive API responses.",
		Remediation: "Allow only explicitly trusted origins, never reflect the Origin header blindly, and avoid Access-Control-Allow-Credentials unless required.",
		References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"}},
	{ID: "info-disclosure", Name: "Sensitive Information Disclosure", Severity: "medium", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", CWE: "CWE-200", OWASP: a01,
		Description: "The application exposes information that is not required by users, such as stack traces, internal paths, configuration files, personal data or credentials.",
		Impact:      "Disclosed details help attackers plan further attacks or directly compromise confidentiality of data.",
		Remediation: "Remove sensitive data from responses, disable verbose errors in production, restrict access to configuration and backup files, and review API responses for over-exposure.",
		References:  []string{"https://cwe.mitre.org/data/definitions/200.html"}},
	{ID: "security-headers", Name: "Missing Security Headers", Severity: "low", CVSSVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", CWE: "CWE-693", OWASP: a05,
		Description: "Responses do not include recommended security headers such as Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options or frame protections.",
		Impact:      "Browser-side defences against XSS, clickjacking, MIME sniffing and protocol downgrade are not enabled, increasing the impact of other weaknesses.",
		Remediation: "Configure Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options: nosniff, frame-ancestors (or X-Frame-Options) and a restrictive Referrer-Policy.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"}},
	{ID: "clickjacking", Name: "Clickjacking", Severity: "low", CVSSVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N", CWE: "CWE-1021", OWASP: a05,
		Description: "Pages performing sensitive actions can be framed by other origins.",
		Impact:      "Attackers can trick users into clicking hidden controls in a framed page.",
		Remediation: "Send Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: DENY) on all pages.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html"}},
	{ID: "rate-limit", Name: "Missing Rate Limiting", Severity: "low", CVSSVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L", CWE: "CWE-770", OWASP: a04,
		Description: "Endpoints accept an unlimited number of requests from a client.",
		Impact:      "Attackers can enumerate data, brute-force secrets or exhaust resources.",
		Remediation: "Apply rate limits and quotas per user, token and source address, especially on authentication, OTP and expensive endpoints.",
		References:  []string{"https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/"}},
	{ID: "outdated", Name: "Vulnerable and Outdated Components", Severity: "medium", CVSSVector: "", CWE: "CWE-1104", OWASP: a06,
		Description: "The application uses components with known vulnerabilities or that are no longer supported.",
		Impact:      "Known exploits for the affected versions may be usable against the application.",
		Remediation: "Upgrade the affected components to supported, patched versions and maintain a dependency inventory with automated vulnerability monitoring.",
		References:  []string{"https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"}},
	{ID: "crypto", Name: "Weak Transport or Cryptography", Severity: "medium", CVSSVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", CWE: "CWE-327", OWASP: a02,
		Description: "Sensitive data is transmitted or stored without adequate cryptographic protection (for example plain HTTP, deprecated TLS versions or weak algorithms).",
		Impact:      "Attackers positioned on the network or with access to storage can read or alter sensitive data.",
		Remediation: "Serve all content over TLS 1.2+ with strong cipher suites and HSTS, and use modern, vetted algorithms for data at rest.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"}},
	{ID: "business-logic", Name: "Business Logic Flaw", Severity: "medium", CVSSVector: "", CWE: "CWE-840", OWASP: a04,
		Description: "The application's workflow can be abused in a way its designers did not intend.",
		Impact:      "Depends on the flaw; may include financial loss, fraud or bypass of business rules.",
		Remediation: "Enforce business rules server-side, validate state transitions and add tests for abuse cases.",
		References:  []string{"https://owasp.org/www-community/vulnerabilities/Business_logic_vulnerability"}},
	{ID: "other", Name: "Other", Severity: "info"},
}

// FindVulnType returns a catalog entry by id or name.
func FindVulnType(idOrName string) (VulnType, bool) {
	for _, v := range Catalog {
		if v.ID == idOrName || v.Name == idOrName {
			return v, true
		}
	}
	return VulnType{}, false
}
