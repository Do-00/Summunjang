"""스크립트 공통: 프로젝트 루트를 import 경로에 넣고 .env를 환경변수로 읽는다."""
import os
import socket
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def load_env() -> None:
    """프로젝트 루트의 .env를 읽는다. 이미 설정된 환경변수는 덮어쓰지 않는다."""
    env_file = ROOT / ".env"
    if not env_file.exists():
        sys.exit(".env 파일이 없다. .env.example을 .env로 복사해 값을 채운다.")
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def require(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value or "<" in value:
        sys.exit(f".env의 {name} 값이 비어 있다.")
    return value


def optional(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def repro_credential():
    """재현용 서비스 주체(1-7). 복구 주체(Function MI)와 이력에서 구분된다."""
    from azure.identity import ClientSecretCredential
    return ClientSecretCredential(require("REPRO_TENANT_ID"), require("REPRO_CLIENT_ID"),
                                  require("REPRO_CLIENT_SECRET"))


def my_credential():
    """az login 한 내 계정."""
    from azure.identity import AzureCliCredential
    return AzureCliCredential()


def http_code(url: str, timeout: float = 5.0) -> int:
    """로그인 없는 GET의 응답 코드. 연결 실패는 -1. 자격증명을 절대 붙이지 않는다."""
    request = urllib.request.Request(url, headers={"User-Agent": "config-guard-probe/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status
    except urllib.error.HTTPError as err:
        return err.code
    except Exception:
        return -1


def tcp_open(host: str, port: int, timeout: float = 2.0) -> bool:
    """nc -zv와 같은 도달성 확인. 로그인은 하지 않는다."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False
