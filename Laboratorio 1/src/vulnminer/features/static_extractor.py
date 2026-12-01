"""Extractor complementario de características estáticas numéricas compatible con Scikit-learn (RF04).

Importante (Restricción Principal del PDF):
Este transformador NO asigna etiquetas OWASP ni reemplaza al modelo supervisado. Calcula 26 variables
numéricas continuas/conteos sobre consultas dinámicas, autenticación, autorización, validación,
criptografía, excepciones, credenciales, endpoints REST, deserialización y configuraciones para nutrir
al clasificador supervisado junto con la matriz léxica TF-IDF.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

from vulnminer.features.code_tokenizer import strip_comments_preserving_strings

STATIC_FEATURE_SPECS: tuple[tuple[str, str, str], ...] = (
    ("line_count", "Estructura", "Número total de líneas del fragmento analizado."),
    ("char_count_log", "Estructura", "Logaritmo natural ln(1 + caracteres) para amortiguar fragmentos largos."),
    ("avg_line_length", "Estructura", "Promedio de caracteres por línea en el fragmento."),
    ("sql_keyword_count", "Consultas BD", "Conteo de verbos y cláusulas SQL (SELECT, INSERT, UPDATE, DELETE, WHERE)."),
    ("dynamic_query_concat", "Consultas BD", "Indicador/conteo de concatenación o f-strings junto a consultas dinámicas."),
    ("parameterized_query_signal", "Consultas BD", "Uso de consultas parametrizadas seguras (PreparedStatement, ?, filter_by)."),
    ("jwt_or_token_usage", "Autenticación", "Uso de librerías o cabeceras de tokens JWT/sesión."),
    ("jwt_weak_verification_signal", "Autenticación", "Señales de verificación omitida o débil en JWT (verify_signature=False, alg none, decode sin verify)."),
    ("strong_auth_verification_signal", "Autenticación", "Uso de verificación robusta (bcrypt, passwordEncoder.matches, JWT.require, compare_digest)."),
    ("rest_endpoint_count", "Endpoints REST", "Conteo de rutas/anotaciones REST en Spring, JAX-RS, FastAPI o Flask."),
    ("path_or_object_id_param", "Autorización", "Presencia de parámetros de ID de objeto en ruta o query (@PathVariable, {id}, request.args)."),
    ("authorization_or_owner_check", "Autorización", "Verificación explícita de propietario, rol o permiso (owner, @PreAuthorize, hasRole, 403)."),
    ("permissive_access_signal", "Autorización", "Directivas de acceso irrestricto (permitAll, security: [])."),
    ("input_validation_signal", "Validación", "Mecanismos de validación, cotas o listas blancas (@Valid, ALLOWED_, isSiteLocalAddress, encodeForHTML)."),
    ("unbounded_resource_signal", "Recursos API", "Operaciones sin límite aparente (findAll(), .all(), readAllBytes(), extractall())."),
    ("resource_limit_or_timeout_signal", "Recursos API", "Controles de paginación, cuotas de bytes o timeouts explícitos."),
    ("weak_crypto_or_rng_signal", "Criptografía", "Algoritmos criptográficos o PRNG débiles (MD5, SHA-1, DES, ECB, util.Random, random.randint)."),
    ("strong_crypto_or_rng_signal", "Criptografía", "Primitivas criptográficas recomendadas (SHA-256, AES-GCM, SecureRandom, secrets)."),
    ("hardcoded_secret_signal", "Credenciales", "Patrones de contraseñas, claves API o secretos literales frente a variables de entorno."),
    ("env_externalized_secret_signal", "Credenciales", "Carga segura de configuración desde entorno o bóveda (os.environ, ${VAR})."),
    ("os_or_code_exec_signal", "Ejecución", "Invocación de comandos del sistema o evaluación dinámica (Runtime, ProcessBuilder, subprocess, eval)."),
    ("unsafe_deserialization_signal", "Integridad", "Deserializadores inseguros (pickle.loads, yaml.load, ObjectInputStream, XMLDecoder, enableDefaultTyping)."),
    ("safe_serialization_signal", "Integridad", "Parseadores seguros de datos (yaml.safe_load, SafeConstructor, json.loads)."),
    ("exception_or_stacktrace_exposure", "Excepciones", "Exposición de trazas de error, modo debug activo o captura genérica de excepciones."),
    ("outbound_http_client_signal", "Red / SSRF", "Clientes HTTP salientes (requests, urllib, httpx, restTemplate, HttpClient, openStream)."),
    ("supply_chain_and_misconfig_signal", "Config / Supply Chain", "Banderas de configuración o dependencias inseguras (CORS *, USER root, privileged, :latest, http://)."),
)

_COMPILED_PATTERNS: dict[str, re.Pattern[str]] = {
    "sql_keyword_count": re.compile(r"(?i)\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|WHERE)\b"),
    "dynamic_query_concat": re.compile(
        r"""(?ix)
        # Rama 1: SQL keyword en la misma linea que un operador de interpolacion/concatenacion
        (?:SELECT|INSERT|INTO|UPDATE|DELETE|WHERE)[^\n;]{0,120}(?:\+|\bf["']|\.format\(|%\s*\()
        # Rama 2: execute() recibe directamente un f-string o concatenacion en el mismo argumento
        | (?:executeQuery|executeUpdate|execute|createQuery)\s*\([^\n)]{0,120}(?:\+|\bf["'])
        # Rama 3: asignacion a variable donde el RHS es un f-string que contiene clausula SQL
        # Detecta: query = f"SELECT ...", sql = f"INSERT ...", etc. (construccion multilinea)
        | \b\w+\s*=\s*f["'](?:[^"'\\\n]|\\.)*?(?:SELECT|INSERT|UPDATE|DELETE|WHERE)
        # Rama 4: asignacion de cadena literal con concatenacion a variable nombrada de query
        | \b(?:query|sql|stmt|statement|qry)\s*=\s*(?:"[^"\n]{2,}"|'[^'\n]{2,}')\s*\+
        """
    ),
    "parameterized_query_signal": re.compile(
        r"(?i)(?:PreparedStatement|prepareStatement|\?\s*[,\)\"]|filter_by\s*\(|\.where\s*\(|setString\s*\()"
    ),
    "jwt_or_token_usage": re.compile(r"(?i)(?:\bjwt\.|DecodedJWT|\bJwts\.|Bearer\s|Authorization)"),
    "jwt_weak_verification_signal": re.compile(
        r"(?i)(?:verify_signature['\"]?\s*:\s*False|verify_exp['\"]?\s*:\s*False|parseClaimsJwt|JWT\.decode\s*\(|['\"]none['\"]|get_unverified_header)"
    ),
    "strong_auth_verification_signal": re.compile(
        r"(?i)(?:bcrypt\.|passwordEncoder\.matches|JWT\.require\s*\(|compare_digest|oauth2ResourceServer|Algorithm\.RSA256)"
    ),
    "rest_endpoint_count": re.compile(
        r"(?:@(?:Get|Post|Put|Delete|Patch|Request)Mapping|@(?:router|app|bp)\.(?:get|post|put|delete|patch|route)|@(?:GET|POST|PUT|DELETE)|@Path\s*\()"
    ),
    "path_or_object_id_param": re.compile(
        r"(?:@PathVariable|@PathParam|@RequestParam|\{[A-Za-z0-9_]*(?:id|Id|no|No|code|Uuid)\}|<(?:int|uuid):|request\.args\.get)"
    ),
    "authorization_or_owner_check": re.compile(
        r"(?:@PreAuthorize|hasRole\s*\(|owner_id|OwnerUsername|holder_id|customer_id\s*==|AccessDeniedException|status_code\s*=\s*403|HttpStatus\.FORBIDDEN)"
    ),
    "permissive_access_signal": re.compile(r"(?:permitAll\s*\(\s*\)|security\s*:\s*\[\s*\])"),
    "input_validation_signal": re.compile(
        r"(?:@Valid\b|Query\s*\([^)]*(?:ge=|le=)|Math\.min\s*\(|(?:ALLOWED|PERMITTED|APPROVED)_[A-Z_]+|isSiteLocalAddress|is_private|escape_for_html|encodeForHTML)"
    ),
    "unbounded_resource_signal": re.compile(
        r"(?:\.findAll\s*\(\s*\)|\.all\s*\(\s*\)|readAllBytes\s*\(\s*\)|extractall\s*\(|upload\.read\s*\(\s*\)|file\.read\s*\(\s*\))"
    ),
    "resource_limit_or_timeout_signal": re.compile(
        r"(?:PageRequest\.of|\.limit\s*\(|\.offset\s*\(|timeout\s*=|ConnectTimeout|ReadTimeout|MAX_BYTES|MAX_UPLOAD)"
    ),
    "weak_crypto_or_rng_signal": re.compile(
        r"(?i)(?:\bMD5\b|SHA-?1\b|\bDES\b|/ECB/|java\.util\.Random|\bnew\s+Random\s*\(|random\.(?:random|randint|randrange)\s*\()"
    ),
    "strong_crypto_or_rng_signal": re.compile(
        r"(?i)(?:SHA-?256|SHA-?512|AES/GCM|SecureRandom|\bsecrets\.)"
    ),
    "hardcoded_secret_signal": re.compile(
        r"""(?ix)
        (?:password|passwd|secret|signing[-_]?key|api[-_]?key|token|smtp_pass)\s*[:=]\s*['"]?[A-Za-z0-9_!@#%^&*\-]{6,}
        | \bAKIA[0-9A-Z]{12,}\b
        | \b(?:rk|sk)_live_[A-Za-z0-9]{10,}\b
        """
    ),
    "env_externalized_secret_signal": re.compile(
        r"(?:os\.environ|os\.getenv|\$\{[A-Z0-9_]+\}|/run/secrets/)"
    ),
    "os_or_code_exec_signal": re.compile(
        r"(?:Runtime\.getRuntime|ProcessBuilder|\bsubprocess\.|os\.system|os\.popen|\beval\s*\(|\bexec\s*\(|FileInputStream|codecs\.open)"
    ),
    "unsafe_deserialization_signal": re.compile(
        r"(?:pickle\.loads|marshal\.loads|jsonpickle\.decode|yaml\.load\s*\(|UnsafeLoader|ObjectInputStream|XMLDecoder|enableDefaultTyping|new\s+Yaml\s*\(\s*\))"
    ),
    "safe_serialization_signal": re.compile(
        r"(?:yaml\.safe_load|SafeConstructor|json\.loads)"
    ),
    "exception_or_stacktrace_exposure": re.compile(
        r"(?:include-stacktrace\s*[:=]\s*always|\bDEBUG\s*=\s*True|debug\s*=\s*True|TRACING\s*,\s*\"ALL\"|except\s*:)"
    ),
    "outbound_http_client_signal": re.compile(
        r"(?:requests\.(?:get|post|head|request)|urllib\.request\.urlopen|urllib3\.PoolManager|\bhttpx\.|\baiohttp\.|restTemplate\.|HttpClient\.newHttpClient|openStream\s*\(|openConnection\s*\(|webClient\.)"
    ),
    "supply_chain_and_misconfig_signal": re.compile(
        r"""(?ix)
        allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]
        | allowed-origins\s*=\s*\*
        | origins\s*:\s*\[\s*['"]\*['"]\s*\]
        | \bUSER\s+root\b
        | privileged\s*:\s*true
        | chmod\s+-R\s+777
        | 0\.0\.0\.0
        | ssl\.enabled\s*=\s*false
        | verify\s*=\s*False
        | :latest\b
        | <version>(?:LATEST|RELEASE|\[\d[^<]*)</version>
        | http://
        | --trusted-host
        | allowInsecureProtocol
        | \|\s*(?:sh|bash)\b
        """
    ),
}


class StaticFeatureExtractor(BaseEstimator, TransformerMixin):
    """Transformador Scikit-learn sin estado entrenable que extrae 26 señales estáticas por fragmento."""

    def fit(self, X: Iterable[str], y: object = None) -> StaticFeatureExtractor:
        self.n_features_out_ = len(STATIC_FEATURE_SPECS)
        return self

    def transform(self, X: Iterable[str]) -> np.ndarray:
        rows: list[list[float]] = []
        for raw_snippet in X:
            text = str(raw_snippet) if raw_snippet is not None else ""
            cleaned = strip_comments_preserving_strings(text)
            lines = text.splitlines() or [""]
            n_lines = float(len(lines))
            n_chars = float(len(text))
            avg_len = n_chars / max(n_lines, 1.0)

            vec: list[float] = [
                n_lines,
                math.log1p(n_chars),
                avg_len,
            ]
            for feat_name, _, _ in STATIC_FEATURE_SPECS[3:]:
                pattern = _COMPILED_PATTERNS[feat_name]
                matches = len(pattern.findall(cleaned))
                # Evitar falsos disparos de hardcoded_secret cuando en realidad usa placeholder ${VAR}
                if feat_name == "hardcoded_secret_signal" and "${" in cleaned:
                    matches = max(0, matches - cleaned.count("${"))
                vec.append(float(matches))
            rows.append(vec)
        return np.asarray(rows, dtype=np.float64)

    def get_feature_names_out(self, input_features: object = None) -> np.ndarray:
        return np.asarray([name for name, _, _ in STATIC_FEATURE_SPECS], dtype=object)
