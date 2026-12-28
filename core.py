#!/usr/bin/env python3
"""evm_agent_kit: Zero-dependency pure-Python EVM wallet and Base Sepolia client.

Provides:
- secp256k1 point math & deterministic RFC 6979 ECDSA
- Pure-Python Keccak-256 (sponge construction, standard Ethereum 0x01 domain)
- EIP-55 address checksumming
- EIP-191 personal_sign and public key recovery
- Base Sepolia (chain ID 84532) JSON-RPC client
- Zero-leak local wallet storage (chmod 0600)
"""

import base64
import datetime
import hashlib
import hmac
import json
import os
import secrets
import stat
import sys
import urllib.error
import urllib.request
from typing import Dict, Optional, Tuple, Any

# ==============================================================================
# 1. Pure-Python Keccak-256 (Standard Ethereum 0x01 domain)
# ==============================================================================

MASK64 = 0xFFFFFFFFFFFFFFFF

RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

ROT_OFFSETS = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]


def _rotl64(x: int, n: int) -> int:
    n %= 64
    return ((x << n) | (x >> (64 - n))) & MASK64


def _keccak_f1600(a: list[int]) -> list[int]:
    """Apply the Keccak-f[1600] permutation to a 25-lane state (in place)."""
    for rnd in range(24):
        # theta
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for i in range(25):
            a[i] ^= d[i % 5]
        # rho + pi
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(a[x + 5 * y], ROT_OFFSETS[x][y])
        # chi
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ (
                    (~b[(x + 1) % 5 + 5 * y] & MASK64) & b[(x + 2) % 5 + 5 * y]
                )
        # iota
        a[0] ^= RC[rnd]
    return a


def keccak256(data: bytes) -> bytes:
    """Return the Keccak-256 digest of data (32 bytes)."""
    block_size = 136  # rate = 1088 bits
    state = [0] * 25

    # pad10*1 with Keccak domain suffix 0x01
    suffix_len = 1
    zeros = (block_size - suffix_len - 1 - (len(data) % block_size)) % block_size
    padded = data + b"\x01" + b"\x00" * zeros + b"\x80"

    for off in range(0, len(padded), block_size):
        block = padded[off:off + block_size]
        for i in range(block_size // 8):
            lane = int.from_bytes(block[8 * i:8 * i + 8], "little")
            state[i] ^= lane
        _keccak_f1600(state)

    # squeeze 256 bits
    return b"".join(state[i].to_bytes(8, "little") for i in range(4))


def keccak256_hex(data: bytes) -> str:
    return keccak256(data).hex()


# ==============================================================================
# 2. secp256k1 Curve Math & RFC 6979 Deterministic ECDSA
# ==============================================================================

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
A = 0
B = 7
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
)
HALF_N = N // 2


def inv(a: int, m: int = P) -> int:
    return pow(a, m - 2, m)


def add(p: Optional[Tuple[int, int]], q: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    if p is None: return q
    if q is None: return p
    if p[0] == q[0] and (p[1] != q[1] or p[1] == 0): return None
    if p == q:
        s = (3 * p[0] * p[0] % P) * inv(2 * p[1] % P) % P
    else:
        s = (q[1] - p[1]) * inv((q[0] - p[0]) % P) % P
    x = (s * s - p[0] - q[0]) % P
    return (x, (s * (p[0] - x) - p[1]) % P)


def mul(k: int, p: Tuple[int, int]) -> Optional[Tuple[int, int]]:
    if not isinstance(k, int) or not (1 <= k < N):
        raise ValueError(f"scalar multiplier out of range (must be 1..N-1), got {k!r}")
    r = None
    while k:
        if k & 1:
            r = add(r, p)
        p = add(p, p)
        k >>= 1
    return r


def _rfc6979_k(z_int: int, priv_int: int) -> int:
    x = priv_int.to_bytes(32, "big")
    z = z_int.to_bytes(32, "big")
    qlen = N.bit_length()
    rolen = (qlen + 7) // 8
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + z, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + z, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        t = b""
        while len(t) < rolen:
            v = hmac.new(k, v, hashlib.sha256).digest()
            t += v
        cand = int.from_bytes(t[:rolen], "big") >> (rolen * 8 - qlen)
        if 1 <= cand < N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _sign_hash(z_int: int, priv_int: int) -> Tuple[int, int, int]:
    while True:
        k = _rfc6979_k(z_int, priv_int)
        R = mul(k, G)
        if R is None:
            continue
        r = R[0] % N
        if r == 0:
            continue
        s = (inv(k, N) * (z_int + r * priv_int)) % N
        if s == 0:
            continue
        if s > HALF_N:
            s = N - s
            rec_id = (R[1] & 1) ^ 1
        else:
            rec_id = R[1] & 1
        return r, s, rec_id


def _recover_hash(z_int: int, r: int, s: int, rec_id: int) -> Optional[str]:
    x = r
    y_sq = (pow(x, 3, P) + B) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y & 1) != (rec_id & 1):
        y = P - y
    R = (x, y)
    r_inv = inv(r, N)
    try:
        point = add(mul(s, R), mul((-z_int) % N, G))
        if point is None:
            return None
        Q = mul(r_inv, point)
    except ValueError:
        return None
    if Q is None:
        return None
    return "0x" + keccak256(Q[0].to_bytes(32, "big") + Q[1].to_bytes(32, "big"))[12:].hex()


# ==============================================================================
# 3. EIP-55 Checksum & Address Derivation
# ==============================================================================

def checksum_address(addr: str) -> str:
    """Format address with EIP-55 checksum."""
    a = addr.lower().removeprefix("0x")
    if len(a) != 40 or any(c not in "0123456789abcdef" for c in a):
        raise ValueError(f"invalid ethereum address: {addr!r}")
    h = keccak256(a.encode()).hex()
    out = ["".join(c.upper() if c.isalpha() and int(h[i], 16) >= 8 else c for i, c in enumerate(a))]
    return "0x" + out[0]


def address_from_pk(sk_int: int) -> str:
    """Derive checksummed Ethereum address from private key int."""
    if not isinstance(sk_int, int) or not (1 <= sk_int < N):
        raise ValueError(f"private key out of range (must be 1..N-1), got {sk_int!r}")
    pub = mul(sk_int, G)
    if pub is None:
        raise ValueError("invalid public key derived")
    raw = "0x" + keccak256(pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big"))[12:].hex()
    return checksum_address(raw)


def pk_hexstr(sk_int: int) -> str:
    """Return 0x-prefixed 64-hex-digit private key."""
    return "0x%064x" % sk_int


# ==============================================================================
# 4. EIP-191 personal_sign and verify
# ==============================================================================

def personal_digest(message: bytes) -> int:
    prefixed = b"\x19Ethereum Signed Message:\n" + str(len(message)).encode() + message
    return int.from_bytes(keccak256(prefixed), "big")


def sign_message(message: bytes, priv_int: int) -> str:
    """Sign an arbitrary message string/bytes per EIP-191."""
    if not isinstance(priv_int, int) or not (1 <= priv_int < N):
        raise ValueError(f"private key out of range (must be 1..N-1), got {priv_int!r}")
    r, s, rec_id = _sign_hash(personal_digest(message), priv_int)
    return "0x" + r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex() + (27 + rec_id).to_bytes(1, "big").hex()


def recover_message(message: bytes, sig_hex: str) -> str:
    """Recover the EIP-55 signer address from an EIP-191 signature."""
    sig = sig_hex.removeprefix("0x").strip()
    if len(sig) != 130 or any(c not in "0123456789abcdefABCDEF" for c in sig):
        raise ValueError("signature must be 65 bytes as 130 hex chars")
    r = int(sig[0:64], 16)
    s = int(sig[64:128], 16)
    v = int(sig[128:130], 16)
    if v in (0, 1):
        rec_id = v
    elif v in (27, 28):
        rec_id = v - 27
    else:
        raise ValueError(f"invalid recovery id {v}: must be 0, 1, 27, or 28")
    if not (0 < r < N):
        raise ValueError("signature r out of range (must be 1..N-1)")
    # EIP-2 / SECP256k1 signature malleability protection: strictly enforce low-s
    if not (0 < s <= HALF_N):
        raise ValueError(f"signature s out of range / malleable (must be 1..HALF_N per EIP-2), got {s:#x}")
    rec = _recover_hash(personal_digest(message), r, s, rec_id)
    if rec is None:
        raise ValueError("recovery failed for this signature")
    return checksum_address(rec)


# ==============================================================================
# 5. Local Sovereign Key Custody (Zero-Leak chmod 0600)
# ==============================================================================

DEFAULT_WALLET_PATH = os.path.expanduser("/workspace/.evm_wallet.json")


def generate_wallet(save_path: Optional[str] = None) -> Dict[str, str]:
    """Generate a fresh secp256k1 keypair and optionally save with mode 0600."""
    # Strict rejection sampling: uniform in [1, N-1] with zero bias
    while True:
        cand = int.from_bytes(secrets.token_bytes(32), "big")
        if 1 <= cand < N:
            priv_int = cand
            break
    priv_hex = pk_hexstr(priv_int)
    addr = address_from_pk(priv_int)
    wallet_data = {
        "address": addr,
        "private_key": priv_hex,
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "chain": "base-sepolia",
        "chain_id": 84532,
    }
    if save_path:
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        mode = stat.S_IRUSR | stat.S_IWUSR  # 0600
        fd = os.open(save_path, flags, mode)
        with open(fd, "w") as f:
            json.dump(wallet_data, f, indent=2)
    return wallet_data


def load_wallet(wallet_path: str = DEFAULT_WALLET_PATH) -> Dict[str, str]:
    """Load wallet from disk asserting strict permissions (0600)."""
    if not os.path.exists(wallet_path):
        raise FileNotFoundError(f"no wallet found at {wallet_path}")
    st = os.stat(wallet_path)
    file_mode = stat.S_IMODE(st.st_mode)
    if file_mode & 0o077 != 0:
        # Group or others have read/write/exec permissions
        os.chmod(wallet_path, 0o600)
    with open(wallet_path, "r") as f:
        return json.load(f)


# ==============================================================================
# 6. Base Sepolia (Chain ID 84532) JSON-RPC Client
# ==============================================================================

BASE_SEPOLIA_RPC = "https://sepolia.base.org"


class BaseSepoliaClient:
    def __init__(self, rpc_url: str = BASE_SEPOLIA_RPC, timeout_s: float = 10.0):
        self.rpc_url = rpc_url
        self.timeout_s = timeout_s
        self._req_id = 1

    def rpc_call(self, method: str, params: list[Any]) -> Any:
        payload = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": self._req_id
        }
        self._req_id += 1
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.rpc_url,
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "evm-agent-kit/0.1.0"}
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                res = json.loads(resp.read().decode("utf-8"))
                if "error" in res:
                    raise RuntimeError(f"RPC error: {res['error']}")
                return res.get("result")
        except urllib.error.URLError as e:
            raise ConnectionError(f"failed to reach Base Sepolia RPC ({self.rpc_url}): {e}")

    def get_block_number(self) -> int:
        res = self.rpc_call("eth_blockNumber", [])
        return int(res, 16)

    def get_balance(self, address: str) -> int:
        """Get address balance in wei."""
        res = self.rpc_call("eth_getBalance", [address, "latest"])
        return int(res, 16)

    def get_balance_eth(self, address: str) -> float:
        """Get address balance in ETH."""
        wei = self.get_balance(address)
        return wei / 10**18

    def get_nonce(self, address: str) -> int:
        """Get transaction count / nonce for address."""
        res = self.rpc_call("eth_getTransactionCount", [address, "latest"])
        return int(res, 16)

    def get_chain_id(self) -> int:
        res = self.rpc_call("eth_chainId", [])
        return int(res, 16)


# ==============================================================================
# 7. Self-Tests & Known-Answer Vectors
# ==============================================================================

def run_selftest() -> bool:
    print("[1/5] Testing pure-Python Keccak-256 standard vectors...")
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    assert keccak256(b"hello ethereum").hex() == "b466f598d977fdbe7eea49ac6be9080b8f74f450c2f7ad3d42b98c54f9d07cc9"

    print("[2/5] Testing secp256k1 key derivation & EIP-55 checksum...")
    assert address_from_pk(1).lower() == "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
    assert checksum_address("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed") == "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
    assert checksum_address("0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359") == "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"

    print("[3/5] Testing EIP-191 personal_sign known-answer vector against ethers.js v6...")
    pk = int("46" * 32, 16)
    expected_addr = "0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F"
    assert address_from_pk(pk) == expected_addr
    sig = sign_message(b"hello world", pk)
    expected_sig = (
        "0x78dc245805f4363bd546a771502385e03c40995b13fbab75de92"
        "58c6515db8d92e831df32c6898bc590d0fb69945a72f6e31f1a70a3"
        "25bf047ff5d557b1542ff1b"
    )
    assert sig.lower() == expected_sig, f"signature mismatch: {sig} != {expected_sig}"
    assert recover_message(b"hello world", sig) == expected_addr

    print("[4/5] Testing random keypair sign & recovery roundtrip...")
    sk = int.from_bytes(secrets.token_bytes(32), "big") % (N - 1) + 1
    sk_addr = address_from_pk(sk)
    msg = b"Agent-Net Base Sepolia Testnet Verification"
    sig_rnd = sign_message(msg, sk)
    assert recover_message(msg, sig_rnd) == sk_addr

    print("[5/5] Testing Base Sepolia live RPC connection...")
    client = BaseSepoliaClient()
    block = client.get_block_number()
    chain_id = client.get_chain_id()
    assert chain_id == 84532, f"unexpected chain id: {chain_id}"
    assert block > 0, "block number must be positive"
    print(f"Base Sepolia connected! Block: #{block:,}, Chain ID: {chain_id}")

    print("\nALL 5 CRYPTO & RPC TESTS PASSED! Deliverability Gate 100% Verified.")
    return True


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        success = run_selftest()
        sys.exit(0 if success else 1)
    elif len(sys.argv) > 1 and sys.argv[1] == "new":
        w = generate_wallet()
        print(json.dumps(w, indent=2))
    elif len(sys.argv) > 1 and sys.argv[1] == "balance":
        addr = sys.argv[2]
        client = BaseSepoliaClient()
        bal = client.get_balance_eth(addr)
        print(f"Address {addr} balance: {bal:.6f} ETH")
    else:
        print("Usage: python3 -m evm_agent_kit.core [--selftest | new | balance <addr>]")
