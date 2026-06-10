import sys
from pathlib import Path

# 让测试可以 import app 包
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
