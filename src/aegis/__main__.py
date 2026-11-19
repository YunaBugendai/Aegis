import sys

from .cli import main

try:
    code = main()
except BrokenPipeError:      # e.g. `aegis rules | head`
    code = 0
sys.exit(code)
