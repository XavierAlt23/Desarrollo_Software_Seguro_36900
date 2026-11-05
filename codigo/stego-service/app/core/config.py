from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "stego-service"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"
    API_PREFIX: str = "/api"

    # ==========================================
    # Base de datos propia de STEGO
    # (nunca la de AUTH)
    # ==========================================
    DATABASE_URL: str

    # ==========================================
    # AUTH (única autoridad de identidad)
    # ==========================================
    AUTH_SERVICE_URL: str = "http://127.0.0.1:3001"
    AUTH_AUTHZ_CHECK_PATH: str = "/internal/authorization/check"
    AUTH_TIMEOUT_SECONDS: float = 3.0

    # Identidad de STEGO ante AUTH (autenticación entre servicios)
    SERVICE_API_KEY: str

    # Canal seguro hacia AUTH: TLS 1.3 con autenticación mutua (mTLS).
    #   AUTH_CA_CERT_PATH      CA que firmó el certificado de AUTH
    #   AUTH_CLIENT_CERT_PATH  certificado de cliente de STEGO (CN=stego-service)
    #   AUTH_CLIENT_KEY_PATH   su clave privada
    # Con AUTH_REQUIRE_TLS=true, STEGO se niega a iniciar si la URL de AUTH
    # no es https:// o falta el certificado de cliente.
    AUTH_CA_CERT_PATH: str = ""
    AUTH_CLIENT_CERT_PATH: str = ""
    AUTH_CLIENT_KEY_PATH: str = ""
    AUTH_REQUIRE_TLS: bool = False

    # Verificación criptográfica local opcional (RS256/ES256 con clave
    # pública). Si se deja vacío, la validez del token la decide AUTH.
    JWT_PUBLIC_KEY: str = ""
    # Alternativa: ruta a un archivo PEM (útil al montarlo como secreto)
    JWT_PUBLIC_KEY_PATH: str = ""
    JWT_ALGORITHMS: str = "RS256"
    JWT_ISSUER: str = ""
    JWT_AUDIENCE: str = ""

    # ==========================================
    # Archivos
    # ==========================================
    STORAGE_DIR: str = "./storage"
    # Los archivos retenidos en cuarentena se eliminan pasado este plazo
    # (el registro del análisis y su SHA-256 se conservan).
    QUARANTINE_RETENTION_DAYS: int = 30
    QUARANTINE_PURGE_INTERVAL_SECONDS: int = 3600
    MAX_UPLOAD_BYTES: int = 5 * 1024 * 1024
    MAX_IMAGE_PIXELS: int = 25_000_000

    # ==========================================
    # Detector LSB (metas del piloto, ajustables)
    # ==========================================
    # Elegidos con 52 mediciones sobre fotos reales (ver README, sección
    # "Evaluación del detector"); no son mandatos de ninguna norma.
    LSB_THRESHOLD_SUSPECT: float = 0.12
    LSB_THRESHOLD_INCONCLUSIVE: float = 0.06

    # Análisis por usuario y minuto (el análisis consume CPU)
    ANALYZE_RATE_LIMIT_PER_MINUTE: int = 20

    # ==========================================
    # Documentación interactiva
    # ==========================================
    ENABLE_DOCS: bool = True

    CORS_ORIGINS: str = ""

    model_config = SettingsConfigDict(
        env_file=".env",
        case_sensitive=True,
        extra="ignore",
    )

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT.lower() == "production"


settings = Settings()
