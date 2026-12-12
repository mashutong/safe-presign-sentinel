# Safe Multisig Pre-Sign Sentinel & Multi-RPC Failover Pool

![Architecture & Benchmark Preview](docs/preview.png)


Non-custodial (zero private key) EVM multisig risk decoder & monitoring architecture designed to stop blind-signing incidents before signers execute.

## Architecture
1. **Multi-RPC Automatic Failover**: Tracks per-endpoint failures & latency with automatic cooldown rotation on timeout/429.
2. **Pre-Sign Calldata & Operation Decoder**: Flags `DELEGATECALL`, proxy upgrades (`upgradeTo` / `upgradeToAndCall`), Safe owner/guard/module mutations, unlimited ERC-20 approvals, and large native outflows.
3. **Idempotent Alert Ledger**: SQLite deduplication prevents alert storms across restarts.

```bash
python3 -m unittest discover -s tests -v
```
