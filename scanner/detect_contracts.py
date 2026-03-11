from web3 import Web3

from config.rpc_config import MIN_BALANCE_WEI


def get_contract_balance(w3: Web3, address: str) -> int:
    """Return the ETH balance (in wei) held by *address*."""
    return w3.eth.get_balance(Web3.to_checksum_address(address))


def has_code(w3: Web3, address: str) -> bool:
    """Return True if the address has deployed bytecode (is a contract)."""
    code = w3.eth.get_code(Web3.to_checksum_address(address))
    return code not in (b"", b"0x", "0x")


def filter_funded_contracts(
    w3: Web3, addresses: list[str]
) -> list[dict]:
    """Return contracts that hold ETH above the configured threshold.

    Each result dict contains: address, balance_wei, balance_eth.
    """
    funded: list[dict] = []
    for addr in addresses:
        if not has_code(w3, addr):
            continue
        balance = get_contract_balance(w3, addr)
        if balance > MIN_BALANCE_WEI:
            funded.append(
                {
                    "address": addr,
                    "balance_wei": balance,
                    "balance_eth": Web3.from_wei(balance, "ether"),
                }
            )
    return funded
