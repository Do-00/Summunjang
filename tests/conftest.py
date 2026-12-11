import sys
from pathlib import Path

# 프로젝트 루트를 import 경로에 넣는다 (core 패키지를 찾기 위해)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
