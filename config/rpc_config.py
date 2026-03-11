import os


RPC_URL = os.environ.get("ETH_RPC_URL", "http://localhost:8545")

# Number of blocks to scan per batch (keep small for Alchemy free tier)
BATCH_SIZE = int(os.environ.get("ETH_BATCH_SIZE", "10"))

# Minimum ETH balance (in wei) needed for a contract to be flagged
MIN_BALANCE_WEI = int(os.environ.get("ETH_MIN_BALANCE_WEI", "0"))

# Minimum ETH to trigger deep bytecode analysis (saves RPC calls)
MIN_ANALYSIS_ETH = float(os.environ.get("ETH_MIN_ANALYSIS_ETH", "0.1"))

# Number of RPC calls to group in a single JSON-RPC batch request
BATCH_RPC_SIZE = int(os.environ.get("ETH_BATCH_RPC_SIZE", "20"))

# Path to the local SQLite database
DB_PATH = os.environ.get("ETH_DB_PATH", "archeo_results.db")

# Seconds to wait between RPC calls (Alchemy free: ~5 req/s → 0.22s)
RPC_DELAY = float(os.environ.get("ETH_RPC_DELAY", "0.22"))

# Path for the checkpoint file (tracks last scanned block)
CHECKPOINT_PATH = os.environ.get("ETH_CHECKPOINT_PATH", "checkpoint.txt")
