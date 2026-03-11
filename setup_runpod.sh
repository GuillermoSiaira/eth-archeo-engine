#!/bin/bash
# RunPod setup script — run this once when the pod starts
set -e

echo "=== Ethereum Archeo Engine — RunPod Setup ==="

# Install Python dependencies
pip install --quiet web3>=6.0.0

# Load env vars from .env if present
if [ -f .env ]; then
    echo "Loading .env ..."
    set -a
    source .env
    set +a
fi

# Verify RPC connection
python -c "
from scanner.scan_blocks import get_web3
w3 = get_web3()
print(f'Connected OK — chain {w3.eth.chain_id}, latest block {w3.eth.block_number}')
"

echo ""
echo "=== Setup complete ==="
echo ""
echo "Run a scan:"
echo "  python main.py --start 0 --end 500000"
echo ""
echo "Resume after interruption:"
echo "  python main.py --resume --end 4000000"
echo ""
echo "Explore results:"
echo "  python -m cli.explorer top"
echo "  python -m cli.explorer inspect <address>"
echo "  python -m cli.explorer stats"
