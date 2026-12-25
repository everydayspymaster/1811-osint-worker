from __future__ import annotations

import re

from app.http_client import get_client
from app.tools.common import edge, entity, finding, result

BTC_RE = re.compile(r"^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}$")
ETH_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")


async def crypto_lookup(query: str, kind: str) -> dict:
    value = query.strip()
    client = get_client()
    findings = []
    entities = []
    edges = []
    if BTC_RE.match(value):
        url = f"https://blockstream.info/api/address/{value}"
        resp = await client.get(url)
        if resp.status_code == 404:
            findings.append(finding("crypto", "crypto", "Bitcoin address not found", value, url=url, severity="info"))
            return result(findings=findings, hitCount=0, summary="BTC address not found")
        if resp.status_code != 200:
            raise RuntimeError(f"blockstream HTTP {resp.status_code}")
        data = resp.json()
        chain = data.get("chain_stats") or {}
        mempool = data.get("mempool_stats") or {}
        detail = (
            f"funded_txo_sum={chain.get('funded_txo_sum')} spent_txo_sum={chain.get('spent_txo_sum')} "
            f"tx_count={chain.get('tx_count')} mempool_tx={mempool.get('tx_count')}"
        )
        findings.append(
            finding(
                "crypto",
                "crypto",
                f"Bitcoin address {value}",
                detail,
                url=f"https://blockstream.info/address/{value}",
                severity="signal",
            )
        )
        entities.append(entity(f"btc:{value}", "crypto_address", value, "crypto", "high", chain="bitcoin", **chain))
        return result(entities=entities, findings=findings, hitCount=1, summary=detail)
    if ETH_RE.match(value):
        url = "https://ethereum.publicnode.com"
        payload = {"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance", "params": [value, "latest"]}
        resp = await client.post(url, json=payload)
        if resp.status_code != 200:
            raise RuntimeError(f"ETH RPC HTTP {resp.status_code}")
        data = resp.json()
        if data.get("error"):
            raise RuntimeError(str(data["error"]))
        wei = int(data.get("result") or "0x0", 16)
        eth = wei / 10**18
        tx_payload = {"jsonrpc": "2.0", "id": 2, "method": "eth_getTransactionCount", "params": [value, "latest"]}
        tx_resp = await client.post(url, json=tx_payload)
        nonce = int((tx_resp.json().get("result") or "0x0"), 16) if tx_resp.status_code == 200 else None
        detail = f"balance_eth={eth:.8f} nonce={nonce}"
        findings.append(
            finding(
                "crypto",
                "crypto",
                f"Ethereum address {value}",
                detail,
                url=f"https://eth.blockscout.com/address/{value}",
                severity="signal",
            )
        )
        entities.append(
            entity(f"eth:{value.lower()}", "crypto_address", value, "crypto", "high", chain="ethereum", balanceEth=eth, nonce=nonce)
        )
        return result(entities=entities, findings=findings, hitCount=1, summary=detail)
    findings.append(
        finding("crypto", "crypto", "Unrecognized crypto address format", value, severity="warning")
    )
    return result(findings=findings, hitCount=0, summary="unrecognized address format")
