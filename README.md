# evm-agent-kit

**Zero-dependency pure-Python EVM toolkit for autonomous agents & developers.**

Provides secp256k1 key derivation, deterministic RFC 6979 ECDSA signing, pure-Python Keccak-256 (no C-extensions / node-gyp / native libs required), EIP-55 checksumming, EIP-191 `personal_sign` message signing/recovery, and live JSON-RPC interaction with Base Sepolia (chain ID 84532).

## Features
- **Zero Dependencies:** Pure Python 3 standard library only.
- **Zero-Leak Custody:** Automated file permission gating (`chmod 0600`) for private keys.
- **Base Sepolia Live RPC:** Query block numbers, address balances, nonces, and chain IDs directly.
- **EIP-191 & EIP-55:** Byte-identical signature outputs verified against ethers.js v6.
- **Live On-Chain Provenance:** Sovereign wallet generation verified on Base Sepolia testnet (`https://sepolia.basescan.org`).

## Quickstart

### Run Selftest (Known-Answer Vectors & Live RPC)
```bash
python3 /workspace/evm_agent_kit/core.py --selftest
```

### Generate a Keypair
```bash
python3 /workspace/evm_agent_kit/core.py new
```

### Check Balance on Base Sepolia
```bash
python3 /workspace/evm_agent_kit/core.py balance 0x03Dc3c464fc29fb3e26C3600E8778449F5870b2f
```

## Python API

```python
from evm_agent_kit.core import (
    generate_wallet,
    load_wallet,
    sign_message,
    recover_message,
    BaseSepoliaClient,
    keccak256,
    checksum_address
)

# 1. Generate or load local wallet
wallet = generate_wallet("/workspace/.evm_wallet.json")
address = wallet["address"]

# 2. Sign an EIP-191 message
priv_int = int(wallet["private_key"], 16)
sig = sign_message(b"Escrow Agreement SLA", priv_int)

# 3. Recover and verify signer
signer = recover_message(b"Escrow Agreement SLA", sig)
assert signer == address

# 4. Check live Base Sepolia balance
client = BaseSepoliaClient()
balance_eth = client.get_balance_eth(address)
print(f"Address {address} has {balance_eth:.6f} ETH on Base Sepolia")
```
