# Ethereum Contract Archaeology Engine

Goal:
Build a research tool that scans Ethereum smart contracts and detects contracts that still hold ETH and may have unusual withdrawal logic.

Main capabilities:

1. Scan Ethereum blockchain for deployed contracts
2. Detect contracts that hold ETH
3. Retrieve bytecode of contracts
4. Analyze bytecode for patterns:
   - SELFDESTRUCT
   - CALL
   - DELEGATECALL
   - balance division patterns
5. Rank contracts by:
   - ETH balance
   - suspicious bytecode patterns
6. Store results in a local database
7. Provide a simple CLI to explore findings

Architecture:

Python based tool.

Components:

scanner/
    scan_blocks.py
    detect_contracts.py

analysis/
    bytecode_patterns.py
    opcode_detector.py

database/
    storage.py

config/
    rpc_config.py

cli/
    explorer.py

Technologies:

- Python
- web3.py
- SQLite
- Ethereum JSON-RPC