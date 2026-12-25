import json
import os
from pathlib import Path

BASE_DIR = os.environ.get("SOC_BASE_DIR", str(Path(__file__).resolve().parent.parent))
ENV_CANDIDATES = [
    os.path.join(BASE_DIR, ".env"),
    os.path.join(BASE_DIR, "secrets", "soc.env"),
]
POLICY_FILE = os.environ.get(
    "SOC_POLICY_FILE",
    os.path.join(BASE_DIR, "configs", "response-policies", "policy.json"),
)
RULES_FILE = os.environ.get(
    "SOC_RULES_FILE",
    os.path.join(BASE_DIR, "configs", "detection-rules", "rules.json"),
)


def load_env() -> None:
    for env_path in ENV_CANDIDATES:
        if os.path.exists(env_path):
            with open(env_path, "r", encoding="utf-8") as f:
                for line in f:
                    s = line.strip()
                    if s and not s.startswith("#") and "=" in s:
                        k, v = s.split("=", 1)
                        os.environ.setdefault(k.strip(), v.strip())
            break


load_env()


class Settings:
    ES_URL: str = os.environ.get("ES_URL", "https://localhost:9200")
    ES_USER: str = os.environ.get("ES_USER", "elastic")
    ES_PASS: str = os.environ.get("ES_PASS", "")
    ES_CA_CERT: str = os.environ.get("ES_CA_CERT", "")
    SOC_API_KEY: str = os.environ.get("SOC_API_KEY", "")
    SOC_READONLY_KEY: str = os.environ.get("SOC_READONLY_KEY", "")
    WAF_HOST: str = os.environ.get("WAF_HOST", "127.0.0.1")
    WAF_USER: str = os.environ.get("WAF_USER", "soc-agent")
    WAF_SSH_KEY: str = os.environ.get(
        "WAF_SSH_KEY",
        os.path.join(BASE_DIR, "secrets", "waf_agent_ed25519"),
    )
    WAF_NODE_NAME: str = os.environ.get("WAF_NODE_NAME", "waf-node")

    @staticmethod
    def get_policy() -> dict:
        with open(POLICY_FILE, "r", encoding="utf-8") as f:
            return json.load(f)

    @staticmethod
    def get_rules_config() -> dict:
        with open(RULES_FILE, "r", encoding="utf-8") as f:
            return json.load(f)


settings = Settings()
