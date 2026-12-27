"""Additive schema initialization; never resets existing records."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app import create_app
create_app()
print('Legacy and modern schemas initialized without deleting existing records.')
