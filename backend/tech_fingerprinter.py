"""
ProxSynth Deep Tech-Stack & Attack Surface Fingerprinter
Multi-tier heuristic detection engine:
1. HTTP Response Headers & Protocol Signatures
2. Cookie Names, Formats & Session Signatures
3. HTML DOM Meta Tags, Frontend Scripts & Static Asset Paths
4. Framework Debug Tracebacks & Database Syntax Exception Patterns
5. Automatic Attack Surface Cue Mapping & Database Enrichment
"""

import re
import logging
from typing import Dict, Any, List, Optional
import urllib.parse
from sqlalchemy.orm import Session
from backend.database import SessionLocal, TargetAsset

logger = logging.getLogger("proxsynth.tech_fingerprinter")

# ==============================================================================
# SIGNATURE DICTIONARIES & PATTERNS
# ==============================================================================

SERVER_PATTERNS = [
    (r"nginx", "Nginx", "SERVER"),
    (r"apache", "Apache HTTP Server", "SERVER"),
    (r"kestrel", "Kestrel (ASP.NET Core)", "SERVER"),
    (r"microsoft-iis|iis", "Microsoft IIS", "SERVER"),
    (r"caddy", "Caddy Server", "SERVER"),
    (r"gunicorn", "Gunicorn (Python WSGI)", "SERVER"),
    (r"uvicorn", "Uvicorn (Python ASGI)", "SERVER"),
    (r"werkzeug", "Werkzeug (Python Flask)", "SERVER"),
    (r"openresty", "OpenResty (Nginx+Lua)", "SERVER"),
    (r"tomcat", "Apache Tomcat", "SERVER"),
    (r"jetty", "Eclipse Jetty", "SERVER"),
    (r"envoy", "Envoy Proxy", "SERVER"),
    (r"cloudflare", "Cloudflare CDN", "PROXY"),
    (r"varnish", "Varnish Cache", "PROXY"),
]

HEADER_FRAMEWORK_PATTERNS = [
    (r"x-powered-by", r"php(?:\/([0-9.]+))?", "PHP", "PHP"),
    (r"x-powered-by", r"express", "NODE", "Express.js"),
    (r"x-powered-by", r"next\.js", "NODE", "Next.js SSR"),
    (r"x-powered-by", r"nuxt", "NODE", "Nuxt.js SSR"),
    (r"x-powered-by", r"asp\.net", "ASPNET", "ASP.NET"),
    (r"x-powered-by", r"wsgiserver", "PYTHON", "Python WSGI"),
    (r"x-powered-by", r"rails|rack", "RUBY", "Ruby on Rails"),
    (r"x-aspnet-version", r".*", "ASPNET", "ASP.NET"),
    (r"x-aspnetmvc-version", r".*", "ASPNET", "ASP.NET MVC"),
    (r"x-drupal-cache", r".*", "PHP", "Drupal"),
    (r"x-generator", r"wordpress", "WORDPRESS", "WordPress"),
    (r"x-fastapi", r".*", "PYTHON", "FastAPI"),
]

COOKIE_PATTERNS = [
    (r"phpsessid", "PHP", "PHP Native Session"),
    (r"laravel_session", "PHP", "Laravel Framework"),
    (r"xsrf-token", "PHP", "Laravel / Angular XSRF"),
    (r"jsessionid", "JAVA", "Java Servlet / Spring Session"),
    (r"connect\.sid", "NODE", "Express Session"),
    (r"express:sess", "NODE", "Express CookieSession"),
    (r"csrftoken", "PYTHON", "Django Framework"),
    (r"(?<![a-zA-Z0-9_])sessionid", "PYTHON", "Django Session"),
    (r"asp\.net_sessionid", "ASPNET", "ASP.NET Classic"),
    (r"\.aspnetcore\.", "ASPNET", "ASP.NET Core"),
    (r"wordpress_logged_in_", "WORDPRESS", "WordPress Auth Cookie"),
    (r"wp-settings-", "WORDPRESS", "WordPress Settings Cookie"),
    (r"_session_id", "RUBY", "Ruby on Rails Session"),
    (r"grafana_session", "GO", "Grafana"),
]

DOM_AND_ASSET_PATTERNS = [
    (r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s*([0-9.]*)', "WORDPRESS", "WordPress"),
    (r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']Drupal\s*([0-9.]*)', "PHP", "Drupal"),
    (r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']Joomla', "PHP", "Joomla"),
    (r'dummy_for_thymeleaf_parser|th:[a-zA-Z]+=', "JAVA", "Thymeleaf Template Engine"),
    (r'\/wp-content\/|\/wp-includes\/|\/wp-json\/', "WORDPRESS", "WordPress Assets"),
    (r'__NEXT_DATA__|\/_next\/static\/', "NODE", "Next.js SSR"),
    (r'__NUXT__|\/_nuxt\/', "NODE", "Nuxt.js SSR"),
    (r'data-reactroot|id=["\']root["\']', "REACT", "React Frontend"),
    (r'id=["\']app["\']|v-cloak', "VUE", "Vue Frontend"),
    (r'ng-version|ng-app', "ANGULAR", "Angular Frontend"),
    (r'swagger-ui(?:\.min)?\.js|\/swagger-ui\/', "API_DOCS", "Swagger / OpenAPI UI"),
    (r'\/openapi\.json|\/swagger\.json', "API_DOCS", "OpenAPI Spec Endpoint"),
    (r'__schema\s*:\s*\{', "GRAPHQL", "GraphQL Introspection"),
]

TRACEBACK_PATTERNS = [
    (r"Whitelabel Error Page|This application has no explicit mapping for /error", "JAVA", "Spring Boot Whitelabel Error"),
    (r"org\.springframework\.", "JAVA", "Spring Framework Stack Trace"),
    (r"java\.lang\.[A-Za-z]+Exception", "JAVA", "Java Runtime Exception"),
    (r"Traceback \(most recent call last\):", "PYTHON", "Python Traceback"),
    (r"Django Version:\s*[0-9.]+", "PYTHON", "Django Debug Page"),
    (r"Werkzeug powered traceback interpreter|console\.html", "PYTHON", "Werkzeug Debugger Console"),
    (r"Fatal error:\s*Uncaught\s*(?:Exception|Error)", "PHP", "PHP Fatal Error Trace"),
    (r"at Module\._compile\s*\(internal\/modules\/cjs\/loader\.js", "NODE", "Node.js Stack Trace"),
    (r"ActionController::RoutingError|Rails\.root:", "RUBY", "Ruby on Rails Exception"),
    (r"Server Error in '\/' Application|System\.Web\.HttpException", "ASPNET", "ASP.NET Yellow Screen of Death"),
]

DATABASE_SYNTAX_PATTERNS = [
    (r"You have an error in your SQL syntax; check the manual that corresponds to your MySQL", "MYSQL", "MySQL Syntax Error"),
    (r"PG::SyntaxError|ERROR:\s+syntax error at or near", "POSTGRES", "PostgreSQL Syntax Error"),
    (r"sqlite3\.OperationalError:|SQLite/JDBCDriver", "SQLITE", "SQLite Syntax Error"),
    (r"ORA-00933:|ORA-01756:|Oracle error", "ORACLE", "Oracle Syntax Error"),
    (r"Unclosed quotation mark before the character string|Microsoft OLE DB Provider for SQL Server", "MSSQL", "Microsoft SQL Server Error"),
]

# Tech Stack to Target Attack Surface Cue Mapping
STACK_ATTACK_SURFACE_MAP: Dict[str, Dict[str, Any]] = {
    "JAVA": {
        "framework": "Spring Framework / Java Servlet",
        "cues": [
            "Spring SpEL Expression Injection (${...})",
            "Spring Boot Actuator Endpoints (/actuator/env, /actuator/heapdump)",
            "Java ClassLoader / Deserialization vectors",
            "Log4j JNDI Lookup Injection (${jndi:ldap://...})"
        ],
        "categories": ["SSTI", "FRAMEWORK_SPECIFIC", "LFI", "SQLI", "OAST_BLIND_CANARY"]
    },
    "NODE": {
        "framework": "Node.js (Express / Next.js)",
        "cues": [
            "JSON Prototype Pollution (__proto__, constructor.prototype)",
            "Server-Side Template Injection (Pug, EJS, Handlebars)",
            "Local loopback internal microservice SSRF",
            "Node.js Child Process command execution"
        ],
        "categories": ["PROTOTYPE_POLLUTION", "SSTI", "SSRF", "RCE", "XSS"]
    },
    "PYTHON": {
        "framework": "Python (Django / Flask / FastAPI)",
        "cues": [
            "Jinja2 / Mako Server-Side Template Injection (SSTI)",
            "Werkzeug Debug Console code execution / PIN bypass",
            "Python Class Hierarchy MRO introspection",
            "SQLAlchemy / Django ORM parameter injection"
        ],
        "categories": ["SSTI", "RCE", "SQLI", "SSRF"]
    },
    "PHP": {
        "framework": "PHP (Native / Laravel / Symfony)",
        "cues": [
            "PHP Stream Wrapper LFI (php://filter/convert.base64-encode)",
            "PHP Type Juggling magic hash authentication bypass",
            "PHP Object Injection via unserialize()",
            "Null-byte path traversal filter bypasses"
        ],
        "categories": ["LFI", "AUTH_BYPASS", "SQLI", "RCE"]
    },
    "WORDPRESS": {
        "framework": "WordPress CMS",
        "cues": [
            "REST API User Enumeration (/wp-json/wp/v2/users)",
            "XML-RPC Multicall Brute-force Amplification (/xmlrpc.php)",
            "Vulnerable Plugin & Theme Path Traversals",
            "WordPress Options Database disclosure"
        ],
        "categories": ["FRAMEWORK_SPECIFIC", "LFI", "SQLI", "AUTH_BYPASS"]
    },
    "ASPNET": {
        "framework": "Microsoft ASP.NET / IIS",
        "cues": [
            "ASP.NET ViewState deserialization & MAC bypass",
            "Windows command concatenation (& whoami, | type)",
            "Elmah.axd error log sensitive data disclosure",
            "Windows file path traversal (..\\..\\windows\\win.ini)"
        ],
        "categories": ["RCE", "LFI", "SQLI", "FRAMEWORK_SPECIFIC"]
    },
    "RUBY": {
        "framework": "Ruby on Rails / Rack",
        "cues": [
            "ERB Server-Side Template Injection (<%= `id` %>)",
            "Ruby Open3 / IO pipe command injection",
            "Rails mass assignment parameter tampering",
            "Secret_key_base session cookie tampering"
        ],
        "categories": ["SSTI", "RCE", "MASS_ASSIGNMENT", "LFI"]
    },
    "GO": {
        "framework": "Go (Gin / Fiber / Chi)",
        "cues": [
            "Go Memory Buffer boundary testing",
            "Path traversal via clean URL discrepancies",
            "Fast HTTP Request Smuggling"
        ],
        "categories": ["LFI", "SSRF", "AUTH_BYPASS"]
    },
    "GRAPHQL": {
        "framework": "GraphQL Engine",
        "cues": [
            "Full Schema Introspection extraction (__schema)",
            "Alias batching / computational DoS amplification",
            "Field suggestion error enumeration",
            "Circular query resource exhaustion"
        ],
        "categories": ["GRAPHQL", "BUSINESS_LOGIC", "AUTH_BYPASS"]
    }
}


def fingerprint_tech_stack(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[str] = None,
    response_headers: Optional[Dict[str, str]] = None,
    response_body: Optional[str] = None,
    status_code: Optional[int] = None
) -> Dict[str, Any]:
    """
    Executes deep, multi-tier tech stack fingerprinting across HTTP headers, cookies,
    DOM meta elements, script assets, and error tracebacks.
    """
    clean_url = url or ""
    req_hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    resp_hdrs = {str(k).lower(): str(v) for k, v in (response_headers or {}).items()}
    combined_body = f"{body or ''}\n{response_body or ''}"
    
    technologies: List[str] = []
    evidence: List[str] = []
    detected_stacks: Dict[str, int] = {}  # stack -> confidence weight

    def add_hit(stack: str, tech_name: str, reason: str, weight: int = 10):
        if stack not in detected_stacks:
            detected_stacks[stack] = 0
        detected_stacks[stack] += weight
        if tech_name not in technologies:
            technologies.append(tech_name)
        evidence.append(f"[{stack}] {reason}")

    # ==========================================================================
    # 1. URL Path Inspection
    # ==========================================================================
    parsed_path = urllib.parse.urlparse(clean_url).path.lower()
    if parsed_path.endswith(".php"):
        add_hit("PHP", "PHP Script", f"URL ends with .php: {parsed_path}", 15)
    elif parsed_path.endswith(".aspx") or parsed_path.endswith(".ashx") or parsed_path.endswith(".axd"):
        add_hit("ASPNET", "ASP.NET", f"URL ends with ASP.NET extension: {parsed_path}", 15)
    elif parsed_path.endswith(".do") or parsed_path.endswith(".action"):
        add_hit("JAVA", "Java Struts / Spring", f"URL ends with Java servlet action: {parsed_path}", 15)
    elif "/wp-" in parsed_path:
        add_hit("WORDPRESS", "WordPress", f"WordPress administrative path detected: {parsed_path}", 20)
    elif "graphql" in parsed_path:
        add_hit("GRAPHQL", "GraphQL API", f"GraphQL endpoint detected in path: {parsed_path}", 15)

    # ==========================================================================
    # 2. Server & Response Header Analysis
    # ==========================================================================
    all_hdrs = {**req_hdrs, **resp_hdrs}
    server_hdr = all_hdrs.get("server", "").lower()
    if server_hdr:
        for pat, s_name, s_type in SERVER_PATTERNS:
            if re.search(pat, server_hdr):
                if s_name not in technologies:
                    technologies.append(s_name)
                evidence.append(f"Header Server: {server_hdr} matches '{s_name}'")
                if "kestrel" in pat or "iis" in pat:
                    add_hit("ASPNET", "Kestrel / IIS", "Server header indicates Microsoft stack", 12)
                elif "tomcat" in pat or "jetty" in pat:
                    add_hit("JAVA", "Tomcat / Jetty", "Server header indicates Java container", 12)
                elif "gunicorn" in pat or "uvicorn" in pat or "werkzeug" in pat:
                    add_hit("PYTHON", "Python WSGI/ASGI", "Server header indicates Python application server", 12)

    # Framework specific headers
    for h_name, pat, stack, tech_name in HEADER_FRAMEWORK_PATTERNS:
        val = all_hdrs.get(h_name, "")
        if val and re.search(pat, val, re.IGNORECASE):
            add_hit(stack, tech_name, f"Header '{h_name}: {val}' matches {tech_name}", 15)

    # ==========================================================================
    # 3. Cookie & Session Signature Analysis
    # ==========================================================================
    cookie_str = resp_hdrs.get("set-cookie", "") + " " + req_hdrs.get("cookie", "")
    for c_pat, stack, tech_name in COOKIE_PATTERNS:
        if re.search(c_pat, cookie_str, re.IGNORECASE):
            add_hit(stack, tech_name, f"Cookie matched signature '{c_pat}' ({tech_name})", 15)

    # ==========================================================================
    # 4. DOM Meta Tags & Frontend Script Assets
    # ==========================================================================
    for d_pat, stack, tech_name in DOM_AND_ASSET_PATTERNS:
        if re.search(d_pat, combined_body, re.IGNORECASE):
            add_hit(stack, tech_name, f"DOM/Asset pattern matched '{d_pat}' ({tech_name})", 12)

    # ==========================================================================
    # 5. Error Traceback & Exception Signatures
    # ==========================================================================
    for t_pat, stack, tech_name in TRACEBACK_PATTERNS:
        if re.search(t_pat, combined_body, re.IGNORECASE):
            add_hit(stack, tech_name, f"Exception/Traceback pattern matched: {tech_name}", 25)

    # Database syntax error indicators
    detected_db = None
    for db_pat, db_name, db_desc in DATABASE_SYNTAX_PATTERNS:
        if re.search(db_pat, combined_body, re.IGNORECASE):
            detected_db = db_name
            if db_name not in technologies:
                technologies.append(db_name)
            evidence.append(f"Database error signature matched: {db_desc}")
            break

    # ==========================================================================
    # 6. Synthesize Primary Stack & Attack Surface Cues
    # ==========================================================================
    primary_stack = "GENERIC"
    confidence = "LOW"

    if detected_stacks:
        # Sort by confidence weight
        sorted_stacks = sorted(detected_stacks.items(), key=lambda x: x[1], reverse=True)
        primary_stack = sorted_stacks[0][0]
        max_score = sorted_stacks[0][1]

        if max_score >= 25:
            confidence = "CONFIRMED"
        elif max_score >= 15:
            confidence = "HIGH"
        elif max_score >= 10:
            confidence = "MEDIUM"
        else:
            confidence = "LOW"

    # Map attack surface cues
    cues_data = STACK_ATTACK_SURFACE_MAP.get(primary_stack, {
        "framework": "Generic Web Application",
        "cues": [
            "OWASP Top 10 Injection Probing (SQLi, XSS)",
            "Path Traversal & Local File Inclusion",
            "Server-Side Request Forgery boundary testing",
            "Broken Object Level Authorization (BOLA/IDOR)"
        ],
        "categories": ["SQLI", "XSS", "LFI", "SSRF", "BOLA_IDOR"]
    })

    return {
        "status": "success",
        "target_url": clean_url,
        "primary_stack": primary_stack,
        "confidence": confidence,
        "technologies": technologies,
        "database": detected_db,
        "framework_details": cues_data.get("framework", primary_stack),
        "evidence_count": len(evidence),
        "evidence": evidence,
        "attack_surface_cues": cues_data.get("cues", []),
        "recommended_payload_categories": cues_data.get("categories", ["SQLI", "XSS", "LFI"])
    }


def enrich_target_asset_with_fingerprint(
    host: str,
    project: str,
    fingerprint: Dict[str, Any],
    db: Optional[Session] = None
) -> None:
    """
    Persists detected tech stack tags into TargetAsset SQLite table so the entire
    autonomous harness and agent memory share the verified environment profile.
    """
    clean_host = (host or "").strip().lower()
    clean_proj = (project or "default").strip().lower()
    if not clean_host:
        return

    should_close = False
    if db is None:
        db = SessionLocal()
        should_close = True

    try:
        asset = db.query(TargetAsset).filter(
            TargetAsset.project == clean_proj,
            TargetAsset.host == clean_host
        ).first()

        if asset:
            existing_tags = set(t.strip() for t in (asset.tags or "").split(",") if t.strip())
            new_stack = fingerprint.get("primary_stack")
            if new_stack and new_stack != "GENERIC":
                existing_tags.add(f"stack:{new_stack}")
            for tech in fingerprint.get("technologies", []):
                existing_tags.add(tech)
            
            asset.tags = ", ".join(sorted(existing_tags))
            if fingerprint.get("framework_details") and not asset.os_info:
                asset.os_info = fingerprint["framework_details"]
            db.commit()
    except Exception as ex:
        db.rollback()
        logger.warning(f"Failed to enrich TargetAsset with fingerprint: {ex}")
    finally:
        if should_close:
            db.close()
