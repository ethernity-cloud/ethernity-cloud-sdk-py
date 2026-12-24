"""ecld-info: everything a developer needs to read or troubleshoot an enclave.

Read-only and free (eth_call + event logs -- no task, no gas, no private key).
Reads your project's identity from .config.json (or --name / --ipfs) and reports:

  NETWORK       name, type, chain id, RPC, contract addresses, live block/health
  TRUSTEDZONE   the gatekeeper enclave's Image Registry record (published,
                certified, key set, image hash, reward address, session)
  SECURELOCK    the executor enclave's Image Registry record
  ESR           registry address, its number of commits, and -- with
                --enclave <wallet> -- this enclave's number of keys and its
                recent StateCommitted events
  EXECUTION     the project's execution object (.config.json EXECUTION block,
                pox-smart-contract-litvm spec/execution-spec.json) and the relays per hour its
                orders need

Subcommands (default: the full summary):
  ecld-info                         full summary of the current project
  ecld-info network                 just the network section
  ecld-info trustedzone             just the trustedzone registration
  ecld-info securelock              just the securelock registration
  ecld-info esr [state|list|...]    the ESR section / detailed ESR queries
  ecld-info execution               just the execution section (no chain)

ESR inspection lives under the `esr` subcommand:
  ecld-info esr address
  ecld-info esr count   [--enclave A]
  ecld-info esr state   --enclave A --key K
  ecld-info esr version --enclave A --key K
  ecld-info esr nonce   --enclave A --key K
  ecld-info esr list    --enclave A [--start N] [--limit M]

The registry is pox-smart-contract-litvm's EnclaveStateRegistry, read with
the securelock's copy of its ABI (esr.abi); a key's CID is held as its
pointer (kind, digest), turned back into the CID's text by the securelock's
ecld_state.pointer_cid.

Registration lookup (ECImageRegistryV4, read with the publish's copy of its
ABI): the record of an image hash, its details, the session the registry
binds it to (getImageSession, getTrustedZoneImageSession) and its suite-2 key
set (imageKeySet, trustedZoneImageKeySet). The hash is --ipfs <hash>, else
that of the newest certified image of --name <n> (getLatestImageVersionPublicKey,
getLatestTrustedZoneImageCertPublicKey), else, for the securelock,
.config.json's IPFS_HASH, else the newest certified image of the name the
publish registers it by (PROJECT_NAME, <PROJECT_NAME>-unsafe on an -unsafe
network); the trustedzone is looked up as the publish admits it, under
.config.json's TRUSTED_ZONE_IMAGE. An image is published where it is
certified with its key set and, on a network that is not -unsafe, its
session.

Network: --network NAME, else ESR_NETWORK env, else .config.json
BLOCKCHAIN_NETWORK, else BLOXBERG_TESTNET.
"""

import argparse
import importlib.util
import json
import os
import sys
from pathlib import Path

from ethernity_cloud_sdk_py.commands import execution
from ethernity_cloud_sdk_py.commands.enums import dAppTypes

SECURELOCK_SRC = Path(__file__).resolve().parent / "pynithy" / "build" / "securelock" / "src"

# The ESR section reads an enclave's StateCommitted logs in eth_getLogs
# ranges of at most LOG_RANGE_BLOCKS blocks, inclusive (the LitVM LiteForge
# RPC hosted by Zeeve refuses a wider one: "eth_getLogs range exceeds 3000
# blocks; split the range"), from the head back over at most
# COMMITS_LOOKBACK_BLOCKS blocks.
LOG_RANGE_BLOCKS = 3000
COMMITS_LOOKBACK_BLOCKS = 500_000

# ECImageRegistryV4's ABI, the publish's copy.
IMAGE_REGISTRY_ABI = json.loads((Path(__file__).resolve().parent / "pynithy" / "run" / "image_registry.abi")
                                .read_text(encoding="utf-8"))
# The suite of the key sets ecld-info reads.
KEY_SET_SUITE = 2

def _securelock_state():
    """The securelock's ecld_state, loaded by its file path; its module scope
    imports the standard library only."""
    spec = importlib.util.spec_from_file_location("ecld_info_state", SECURELOCK_SRC / "ecld_state.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ESR_ABI = json.loads((SECURELOCK_SRC / "esr.abi").read_text(encoding="utf-8"))
_STATE = _securelock_state()


def _pointer_cid(kind, digest):
    """The CID text of a registry pointer; None for kind 0, a key never
    committed."""
    return _STATE.pointer_cid(int(kind), bytes(digest)) if int(kind) else None


# ---- shared helpers ---------------------------------------------------------

def _config():
    try:
        with open(".config.json", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _resolve_network(name, cfg):
    from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
    name = (name or os.environ.get("ESR_NETWORK")
            or cfg.get("BLOCKCHAIN_NETWORK") or "BLOXBERG_TESTNET").upper()
    details = BlockchainNetworks.get_details_by_enum_name(name)
    if details is None:
        raise SystemExit("Unknown network '%s'. Known: %s"
                         % (name, ", ".join(m.name for m in BlockchainNetworks)))
    esr = BlockchainNetworks.get_esr_contract_address(name)
    return name, details, esr


def _w3(rpc):
    try:
        from web3 import Web3
    except ImportError:
        raise SystemExit("web3 is required: pip install web3")
    return Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": 15}))


def _key_hash(key):
    from web3 import Web3
    return Web3.keccak(text=key)


def _reg_contract(w3, details):
    from web3 import Web3
    return w3.eth.contract(
        address=Web3.to_checksum_address(details.image_registry_contract_address),
        abi=IMAGE_REGISTRY_ABI)


def _decode_details(d, fallback_name, session, key_set, twin):
    """The record of an image as V4 holds it: `d` its details, `session` the
    session the registry binds it to, `key_set` whether it holds a suite-2
    key set; published where it is certified with its key set and, on a
    network that is not -unsafe (`twin` false), its session."""
    (owner, ipfs, version, _session, _fee, reward, _validated, _published, cert, compose, name) = d
    certified = bool(cert)
    return {
        "name": name or fallback_name,
        "published": certified and key_set and (twin or bool(session)),
        "certified": certified,
        "key_set": key_set,
        "session": session or None,
        "image_ipfs_hash": ipfs or None,
        "image_version": version or None,
        "reward_address": reward,
        "owner": owner,
        "docker_compose_hash": compose or None,
    }


def _lookup_registration(reg, kind, ipfs, name, twin):
    """The record of `kind` ('trustedzone' | 'securelock'): of the image
    `ipfs`, else of the newest certified image of `name`; then its session
    and its suite-2 key set (_decode_details)."""
    trustedzone = kind == "trustedzone"
    functions = reg.functions
    try:
        image = ipfs
        if not image and name:
            latest = (functions.getLatestTrustedZoneImageCertPublicKey if trustedzone
                      else functions.getLatestImageVersionPublicKey)
            try:
                image = latest(name, "v3").call()[0]
            except Exception:
                return {"found": False, "note": "no certified image of '%s' on this network" % name}
        if not image:
            return {"found": False, "note": "no --ipfs or --name to look up"}
        details = (functions.trustedZoneImageDetails if trustedzone else functions.imageDetails)(image).call()
        session = (functions.getTrustedZoneImageSession if trustedzone else functions.getImageSession)(image).call()
        key_set = (functions.trustedZoneImageKeySet if trustedzone else functions.imageKeySet)(
            image, KEY_SET_SUITE).call()
        return _decode_details(details, name or image, session, len(bytes(key_set)) > 0, twin)
    except Exception as e:
        return {"found": False, "error": str(e)}


# ---- sections ---------------------------------------------------------------

def section_network(w3, net_name, details, esr_addr):
    out = {
        "network": net_name,
        "type": details.network_type,
        "chain_id": details.chain_id,
        "rpc": details.rpc_url,
        "eip1559": details.is_eip1559,
        "protocol_contract": details.protocol_contract_address,
        "image_registry": details.image_registry_contract_address,
        "esr_contract": esr_addr or "(not deployed)",
    }
    try:
        out["connected"] = bool(w3.is_connected())
        out["latest_block"] = int(w3.eth.block_number)
    except Exception as e:
        out["connected"] = False
        out["error"] = str(e)
    return out


def section_registration(w3, details, kind, ipfs, name):
    reg = _reg_contract(w3, details)
    return _lookup_registration(reg, kind, ipfs, name, details.is_unsafe)


def section_esr(w3, esr_addr, enclave_wallet, events_n):
    from web3 import Web3
    if not esr_addr:
        return {"note": "ESR is not deployed on this network"}
    esr = _esr_contract(w3, esr_addr)
    out = {"esr_contract": esr_addr}
    try:
        out["registry_commits"] = int(esr.functions.commitSeq().call())
    except Exception:
        pass
    if enclave_wallet:
        enclave = Web3.to_checksum_address(enclave_wallet)
        try:
            out["enclave_keys"] = int(esr.functions.keyCount(enclave).call())
        except Exception:
            pass
        try:
            logs = _recent_commits(w3, esr, enclave, events_n)
            out["recent_commits"] = [{
                "key_hash": "0x" + l["args"]["key"].hex(),
                "version": int(l["args"]["version"]),
                "cid": _pointer_cid(l["args"]["kind"], l["args"]["digest"]),
                "sequence": int(l["args"]["sequence"]),
                "block": l["blockNumber"],
            } for l in logs]
        except Exception as e:
            out["recent_commits_error"] = str(e)
    else:
        out["recent_commits_note"] = (
            "pass --enclave <ESR wallet> to list this enclave's state commits")
    return out


def _recent_commits(w3, esr, enclave, events_n):
    """The enclave's last `events_n` StateCommitted logs within
    COMMITS_LOOKBACK_BLOCKS of the chain head, oldest first. The logs are
    read from the head backwards in ranges of LOG_RANGE_BLOCKS, stopping at
    the range that completes the count."""
    head = int(w3.eth.block_number)
    floor = max(0, head - COMMITS_LOOKBACK_BLOCKS)
    logs = []
    hi = head
    while hi >= floor and len(logs) < events_n:
        lo = max(floor, hi - LOG_RANGE_BLOCKS + 1)
        logs = esr.events.StateCommitted.get_logs(
            argument_filters={"enclave": enclave}, from_block=lo, to_block=hi) + logs
        hi = lo - 1
    return logs[-events_n:]


def section_execution(cfg):
    """The project's execution object from .config.json's EXECUTION block
    (an absent block is the defaults) with the relays per hour its orders
    need, or the schema's message when the block is outside it."""
    esr = cfg.get("ESR")
    esr_enabled = bool(esr.get("enabled")) if isinstance(esr, dict) else False
    try:
        block = execution.validate(execution.parse_block(cfg.get("EXECUTION")))
    except execution.ExecutionError as e:
        return {"error": str(e)}
    return {
        "execution": block,
        "esr_enabled": esr_enabled,
        "relays_per_hour": execution.relays_per_hour(block),
    }


# ---- ESR detailed queries (also exposed as `ecld-esr`) ----------------------

def _esr_contract(w3, esr_addr):
    from web3 import Web3
    return w3.eth.contract(address=Web3.to_checksum_address(esr_addr), abi=ESR_ABI)


def esr_query(args):
    """Handle `ecld-info esr <sub>` / `ecld-esr <sub>`. Returns (obj, human_lines)."""
    from web3 import Web3
    cfg = _config()
    net_name, details, esr_addr = _resolve_network(args.network, cfg)
    esr_addr = args.contract or esr_addr
    rpc = args.rpc or details.rpc_url
    sub = args.esr_cmd or "address"

    if sub == "address":
        return {"network": net_name, "esr_contract": esr_addr or "(not deployed)", "rpc": rpc}
    if not esr_addr:
        raise SystemExit("ESR is not deployed on %s." % net_name)
    w3 = _w3(rpc)
    c = _esr_contract(w3, esr_addr)

    if sub == "count":
        out = {"network": net_name, "registry_commits": int(c.functions.commitSeq().call())}
        if args.enclave:
            out["enclave"] = args.enclave
            out["enclave_keys"] = int(c.functions.keyCount(Web3.to_checksum_address(args.enclave)).call())
        return out
    if sub == "version":
        v = int(c.functions.getVersion(Web3.to_checksum_address(args.enclave),
                                       _key_hash(args.key)).call())
        return {"enclave": args.enclave, "key": args.key, "version": v}
    if sub == "nonce":
        _kind, _digest, version, _committed_block = c.functions.getState(
            Web3.to_checksum_address(args.enclave), _key_hash(args.key)).call()
        return {"enclave": args.enclave, "key": args.key, "nonce": int(version),
                "note": ("the version the registry holds for the key, PUBLIC "
                         "data (free eth_call of getState); 0 = key never "
                         "committed. For exactly-once, pass EXACTLY nonce + 1 "
                         "to commit(): a save under the number n is made "
                         "where n - 1 is the version, and refused under any "
                         "other")}
    if sub == "state":
        enclave = Web3.to_checksum_address(args.enclave)
        kh = _key_hash(args.key)
        kind, digest, version, committed_block = c.functions.getState(enclave, kh).call()
        return {
            "network": net_name, "enclave": args.enclave, "key": args.key,
            "key_hash": "0x" + kh.hex(), "exists": int(version) != 0, "version": int(version),
            "cid": _pointer_cid(kind, digest), "pointer_kind": int(kind),
            "committed_block": int(committed_block),
            "note": "cid points at ENCRYPTED state; only the enclave can decrypt it"}
    if sub == "list":
        enclave = Web3.to_checksum_address(args.enclave)
        keys, total = c.functions.keysOf(enclave, int(args.start), int(args.limit)).call()
        entries = []
        for kh in keys:
            kind, digest, version, committed_block = c.functions.getState(enclave, kh).call()
            entries.append({"key_hash": "0x" + bytes(kh).hex(), "cid": _pointer_cid(kind, digest),
                            "version": int(version), "committed_block": int(committed_block)})
        return {"network": net_name, "enclave": args.enclave, "total": int(total),
                "start": int(args.start), "returned": len(entries), "entries": entries}
    raise SystemExit("unknown esr subcommand: %s" % sub)


# ---- output -----------------------------------------------------------------

def _emit(obj, as_json):
    if as_json:
        print(json.dumps(obj, indent=2, default=str))
        return
    for k, v in obj.items():
        if isinstance(v, list):
            print("%s:" % k)
            for item in v:
                print("  " + json.dumps(item, default=str))
        else:
            print("%s: %s" % (k, v))


def _print_full(info):
    n = info["network"]
    print("NETWORK")
    print("  %s (%s, chain %s)   block %s   %s"
          % (n["network"], n["type"], n["chain_id"],
             n.get("latest_block", "?"), "connected" if n.get("connected") else "NOT CONNECTED"))
    print("  rpc:            %s" % n["rpc"])
    print("  protocol:       %s" % n["protocol_contract"])
    print("  image registry: %s" % n["image_registry"])
    print("  esr:            %s" % n["esr_contract"])

    for label, key in (("TRUSTEDZONE", "trustedzone"), ("SECURELOCK", "securelock")):
        r = info.get(key, {})
        print(label)
        if r.get("image_ipfs_hash"):
            print("  published:    %s   certified: %s   key set: %s"
                  % tuple("yes" if r.get(flag) else "no" for flag in ("published", "certified", "key_set")))
            print("  image hash:   %s" % r.get("image_ipfs_hash"))
            print("  version:      %s" % r.get("image_version"))
            print("  reward addr:  %s" % r.get("reward_address"))
            print("  session:      %s" % (r.get("session") or "none"))
        else:
            print("  not found     (%s)" % (r.get("error") or r.get("note") or "not registered"))

    e = info.get("esr", {})
    print("ESR")
    if e.get("note"):
        print("  %s" % e["note"])
    else:
        print("  registry:     %s" % e.get("esr_contract"))
        if "registry_commits" in e:
            print("  commits:      %s (all enclaves)" % e["registry_commits"])
        if "enclave_keys" in e:
            print("  keys:         %s (this enclave)" % e["enclave_keys"])
        if "recent_commits" in e:
            print("  recent state commits for this enclave: %d" % len(e["recent_commits"]))
            for c in e["recent_commits"]:
                print("    v%s  sequence %s  %s  %s  (block %s)"
                      % (c["version"], c["sequence"], c["key_hash"], c["cid"], c["block"]))
        elif e.get("recent_commits_note"):
            print("  %s" % e["recent_commits_note"])
        elif e.get("recent_commits_error"):
            print("  (could not read commits: %s)" % e["recent_commits_error"])

    _print_execution(info.get("execution", {}))


def _print_execution(x):
    print("EXECUTION")
    if x.get("error"):
        print("  %s" % x["error"])
        return
    b = x["execution"]
    print("  mode:         %s   duration: %s h   parallelism: %s"
          % (b["mode"], b["durationHours"], b["parallelism"]))
    print("  max gflops:   %s%s   headroom: %s%%"
          % (b["maxGflops"], " (any node)" if b["maxGflops"] == 0 else " GFLOPS", b["headroomPercent"]))
    s = b["session"]
    print("  session:      expected inputs %s   keep open %s   renew %s   max renewals %s%s"
          % (s["expectedInputs"], "yes" if s["keepOpen"] else "no", "yes" if s["renew"] else "no",
             s["maxRenewals"], "" if b["mode"] == "session" else "   (applied in mode session)"))
    print("  esr:          expected commits %s   expected new keys %s   (ESR %s)"
          % (b["esr"]["expectedCommits"], b["esr"]["expectedNewKeys"],
             "enabled" if x["esr_enabled"] else "disabled"))
    print("  relays/hour:  %s   (%s)"
          % (x["relays_per_hour"],
             "ceil((expected inputs + 1 + floor(expected commits / 16)) / hours)" if b["mode"] == "session"
             else "0 without a commit, else ceil(expected commits / hours), at least 1"))


# ---- argument parsing -------------------------------------------------------

def _add_common(pp):
    pp.add_argument("--network", help="network enum name")
    pp.add_argument("--json", action="store_true", help="machine-readable JSON output")


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    _add_common(common)

    p = argparse.ArgumentParser(
        prog="ecld-info", parents=[common],
        description="Info about the current enclave and its on-chain activity (read-only).")
    p.add_argument("--name", help="enclave/project name (default: .config.json PROJECT_NAME)")
    p.add_argument("--ipfs", help="exact image IPFS hash for the registry lookup")
    p.add_argument("--enclave", help="the enclave's ESR wallet address (for its state commits)")
    p.add_argument("--events", type=int, default=10, help="recent ESR commits to show")
    sub = p.add_subparsers(dest="section")
    sub.add_parser("network", parents=[common], help="just the network section")
    tz = sub.add_parser("trustedzone", parents=[common], help="just the trustedzone registration")
    tz.add_argument("--name"); tz.add_argument("--ipfs")
    sl = sub.add_parser("securelock", parents=[common], help="just the securelock registration")
    sl.add_argument("--name"); sl.add_argument("--ipfs")
    esr = sub.add_parser("esr", parents=[common], help="the ESR section / detailed ESR queries")
    esr.add_argument("--contract"); esr.add_argument("--rpc")
    esr.add_argument("--enclave"); esr.add_argument("--events", type=int, default=10)
    _add_esr_subs(esr, common)
    sub.add_parser("execution", parents=[common], help="just the execution section (reads no chain)")
    return p


def _add_esr_subs(parent, common):
    esr_sub = parent.add_subparsers(dest="esr_cmd")
    esr_sub.add_parser("address", parents=[common], help="ESR registry address")
    count = esr_sub.add_parser("count", parents=[common])
    count.add_argument("--enclave", help="also the number of this enclave's keys")
    count.add_argument("--contract"); count.add_argument("--rpc")
    for name in ("state", "version", "nonce"):
        sp = esr_sub.add_parser(name, parents=[common])
        sp.add_argument("--enclave", required=True)
        sp.add_argument("--key", required=True)
        sp.add_argument("--contract"); sp.add_argument("--rpc")
    ls = esr_sub.add_parser("list", parents=[common])
    ls.add_argument("--enclave", required=True)
    ls.add_argument("--start", default=0, type=int)
    ls.add_argument("--limit", default=50, type=int)
    ls.add_argument("--contract"); ls.add_argument("--rpc")


def _run(args):
    cfg = _config()

    # ESR detailed queries: `ecld-info esr <sub>`.
    if getattr(args, "section", None) == "esr":
        for a in ("contract", "rpc", "enclave", "esr_cmd"):
            if not hasattr(args, a):
                setattr(args, a, None)
        obj = esr_query(args)
        _emit(obj, args.json)
        return 0

    if getattr(args, "section", None) == "execution":
        x = section_execution(cfg)
        if args.json:
            print(json.dumps(x, indent=2, default=str))
        else:
            _print_execution(x)
        return 0 if "error" not in x else 1

    net_name, details, esr_addr = _resolve_network(args.network, cfg)
    w3 = _w3(details.rpc_url)
    ipfs_given = getattr(args, "ipfs", None)
    name_given = getattr(args, "name", None)
    name = name_given or cfg.get("PROJECT_NAME")
    # The securelock: --ipfs, else --name, else the configuration's hash,
    # else the name the publish registers it by.
    securelock = (ipfs_given or (None if name_given else cfg.get("IPFS_HASH")),
                  name_given or (details.securelock_name(name) if name else None))
    # The trustedzone as the publish admits it: under TRUSTED_ZONE_IMAGE, the
    # network's trustedzone of the Pynithy template where none is configured.
    trustedzone_name = (cfg.get("TRUSTED_ZONE_IMAGE")
                        or details.template_image[dAppTypes.PYNITHY.value].trusted_zone_image)

    section = getattr(args, "section", None)
    if section == "network":
        _emit(section_network(w3, net_name, details, esr_addr), args.json); return 0
    if section == "trustedzone":
        _emit(section_registration(w3, details, "trustedzone", ipfs_given, name_given or trustedzone_name),
              args.json); return 0
    if section == "securelock":
        _emit(section_registration(w3, details, "securelock", *securelock), args.json); return 0

    # full summary
    info = {
        "project": {"name": name or "(unknown)", "dapp_type": cfg.get("DAPP_TYPE"),
                    "version": cfg.get("VERSION")},
        "network": section_network(w3, net_name, details, esr_addr),
        "trustedzone": section_registration(w3, details, "trustedzone", None, trustedzone_name),
        "securelock": section_registration(w3, details, "securelock", *securelock),
        "esr": section_esr(w3, esr_addr, getattr(args, "enclave", None),
                           getattr(args, "events", 10)),
        "execution": section_execution(cfg),
    }
    if args.json:
        print(json.dumps(info, indent=2, default=str))
    else:
        pr = info["project"]
        print("PROJECT  %s%s%s"
              % (pr["name"],
                 "   type " + str(pr["dapp_type"]) if pr.get("dapp_type") else "",
                 "   version " + str(pr["version"]) if pr.get("version") is not None else ""))
        _print_full(info)
    return 0


def main(argv=None):
    p = build_parser()
    args = p.parse_args(argv)
    try:
        return _run(args)
    except SystemExit:
        raise
    except Exception as e:
        print("ecld-info: %s: %s" % (e.__class__.__name__, e), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
