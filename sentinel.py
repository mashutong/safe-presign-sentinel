"""Non-Custodial EVM / Safe Multisig Pre-Sign Risk Decoder & Multi-RPC Failover Pool.

Read-only security helper (zero private keys ever stored):
- Health-scored multi-RPC failover with automatic cooldown on timeout/429/lag
- High-risk Safe calldata & DELEGATECALL analyzer (prevents blind-signing proxy/owner takeovers)
- SQLite idempotency ledger so each Safe tx hash alerts exactly once
- Crisp Telegram Markdown risk-card renderer
"""
from __future__ import annotations

import json
import sqlite3
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple


HIGH_RISK_SELECTORS: Dict[str, Tuple[str, str]] = {
    "0x3659cfe6": ("upgradeTo(address)", "CRITICAL: Proxy implementation upgrade"),
    "0x4f1ef286": ("upgradeToAndCall(address,bytes)", "CRITICAL: Proxy upgrade + arbitrary call"),
    "0xf2fde38b": ("transferOwnership(address)", "CRITICAL: Contract ownership transfer"),
    "0x0d582f13": ("addOwnerWithThreshold(address,uint256)", "CRITICAL: Safe signer added"),
    "0xf8dc5dd9": ("removeOwner(address,address,uint256)", "HIGH: Safe signer removed"),
    "0xe318b52b": ("swapOwner(address,address,address)", "CRITICAL: Safe signer swapped"),
    "0xe19a9dd9": ("setGuard(address)", "CRITICAL: Safe transaction guard modified"),
    "0x610b5925": ("enableModule(address)", "CRITICAL: Safe module enabled (bypasses multisig threshold)"),
    "0x095ea7b3": ("approve(address,uint256)", "MEDIUM: ERC-20 token allowance approval"),
    "0xa9059cbb": ("transfer(address,uint256)", "MEDIUM: Direct ERC-20 token transfer"),
}


@dataclass
class RPCEndpoint:
    name: str
    url: str
    failures: int = 0
    cooldown_until: float = 0.0
    last_latency_ms: float = 0.0


class MultiRPCFailoverPool:
    """Automatic failover pool across N Ethereum/L2 RPC endpoints with circuit-breaker cooldowns."""

    def __init__(self, endpoints: List[Tuple[str, str]], cooldown_sec: float = 30.0) -> None:
        self.endpoints = [RPCEndpoint(name=n, url=u) for n, u in endpoints]
        self.cooldown_sec = cooldown_sec

    def call(
        self,
        method: str,
        params: list,
        transport: Optional[Callable[[str, dict], dict]] = None,
    ) -> Tuple[str, dict]:
        now = time.time()
        candidates = sorted(
            [e for e in self.endpoints if e.cooldown_until <= now],
            key=lambda e: (e.failures, e.last_latency_ms),
        ) or self.endpoints

        payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        last_err: Optional[Exception] = None
        for ep in candidates:
            t0 = time.perf_counter()
            try:
                res = transport(ep.url, payload) if transport else self._http_post(ep.url, payload)
                if "error" in res and res["error"]:
                    raise RuntimeError(f"RPC error from {ep.name}: {res['error']}")
                ep.last_latency_ms = round((time.perf_counter() - t0) * 1000, 1)
                ep.failures = 0
                return ep.name, res
            except Exception as exc:
                ep.failures += 1
                ep.cooldown_until = time.time() + self.cooldown_sec
                last_err = exc
        raise RuntimeError(f"All {len(self.endpoints)} RPC endpoints failed. Last error: {last_err}")

    @staticmethod
    def _http_post(url: str, payload: dict, timeout: float = 8.0) -> dict:
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "SafeSentinel/1.0"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))


@dataclass
class SafeRiskAssessment:
    safe_tx_hash: str
    chain: str
    safe_address: str
    to_address: str
    value_eth: float
    operation: int  # 0=CALL, 1=DELEGATECALL
    decoded_function: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    flags: List[str] = field(default_factory=list)


def abbrev(addr: str) -> str:
    if not addr or len(addr) < 12:
        return addr
    return f"{addr[:6]}...{addr[-4:]}"


def analyze_safe_tx(tx: dict, chain: str = "Ethereum") -> SafeRiskAssessment:
    """Decode selector, DELEGATECALL risk, ETH outflow, and unlimited ERC-20 approvals."""
    data = (tx.get("data") or "0x").lower()
    selector = data[:10] if len(data) >= 10 else "0x"
    op = int(tx.get("operation") or 0)
    value_wei = int(tx.get("value") or 0)
    value_eth = round(value_wei / 1e18, 6)

    flags: List[str] = []
    severity = "LOW"

    if op == 1:
        severity = "CRITICAL"
        flags.append("DELEGATECALL (operation=1): executes external bytecode inside Safe storage context")

    if selector in HIGH_RISK_SELECTORS:
        fn_sig, note = HIGH_RISK_SELECTORS[selector]
        flags.append(note)
        if note.startswith("CRITICAL"):
            severity = "CRITICAL"
        elif note.startswith("HIGH") and severity != "CRITICAL":
            severity = "HIGH"
        elif note.startswith("MEDIUM") and severity == "LOW":
            severity = "MEDIUM"
    elif selector == "0x":
        fn_sig = "Native ETH Transfer"
    else:
        fn_sig = f"Unknown Selector ({selector})"
        flags.append("Unverified calldata selector — run Foundry fork simulation before signing")
        if severity == "LOW":
            severity = "MEDIUM"

    # Detect unlimited ERC-20 approval (uint256 max = ffff...ffff)
    if selector == "0x095ea7b3" and "ffffffffffffffffffffffff" in data:
        flags.append("UNLIMITED ERC-20 allowance detected (2^256 - 1)")
        severity = "HIGH" if severity != "CRITICAL" else severity

    if value_eth >= 10.0:
        flags.append(f"Large native outflow: {value_eth:.4f} ETH")
        if severity == "LOW":
            severity = "HIGH"

    return SafeRiskAssessment(
        safe_tx_hash=tx.get("safeTxHash") or "0xunknown",
        chain=chain,
        safe_address=tx.get("safe") or "",
        to_address=tx.get("to") or "",
        value_eth=value_eth,
        operation=op,
        decoded_function=fn_sig,
        severity=severity,
        flags=flags or ["Standard call — no critical admin selectors detected"],
    )


def format_telegram_card(risk: SafeRiskAssessment, confirmations: int = 1, threshold: int = 3) -> str:
    badge = {"CRITICAL": "[CRITICAL]", "HIGH": "[HIGH]", "MEDIUM": "[MEDIUM]", "LOW": "[LOW]"}[risk.severity]
    op_str = "DELEGATECALL (1)" if risk.operation == 1 else "CALL (0)"
    lines = [
        f"{badge} Safe Multisig Pre-Sign Alert ({risk.chain})",
        f"Safe: {abbrev(risk.safe_address)}  |  Sigs: {confirmations}/{threshold}",
        f"Target: {abbrev(risk.to_address)}  |  Op: {op_str}",
        f"Action: {risk.decoded_function}",
        f"Value: {risk.value_eth:.4f} ETH  |  Tx: {abbrev(risk.safe_tx_hash)}",
        "",
        "Risk Signals:",
        *[f"  - {f}" for f in risk.flags],
    ]
    return "\n".join(lines)


class AlertDedupStore:
    def __init__(self, db_path: str = ":memory:") -> None:
        self.conn = sqlite3.connect(db_path)
        self.conn.execute("CREATE TABLE IF NOT EXISTS sent (tx_hash TEXT PRIMARY KEY)")
        self.conn.commit()

    def should_alert(self, tx_hash: str) -> bool:
        cur = self.conn.execute("INSERT OR IGNORE INTO sent (tx_hash) VALUES (?)", (tx_hash,))
        self.conn.commit()
        return cur.rowcount == 1
